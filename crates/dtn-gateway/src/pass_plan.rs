//!
//! Pass planning (Phase 38) — link scheduling across the gateway
//! transports.
//!
//! The validated SGP4/SDP4 predictor of Phases 34/36/37 produces exact
//! contact windows for one satellite over one ground station
//! ([`crate::tle::Predictor::passes_between`]). This module turns that
//! prediction into a multi-satellite **link schedule**: every element
//! set in the fleet contributes its windows, the merged schedule is
//! ordered by pass start, and a scheduler drives real gateway contacts
//! — the same `contact()` the internet gateway, satellite gateway and
//! daemon use — only while a window is actually open.
//!
//! ```no_run
//! use dtn_gateway::pass_plan::{PassSchedule, PassScheduler, SatPass};
//! use dtn_core::{Node, Strategy};
//! use std::sync::{Arc, Mutex};
//!
//! let tle_text = std::fs::read_to_string("iss.tle").unwrap();
//! let entry = SatPass::new(&tle_text, "gs.example.net:4556", 52.52, 13.40, 10.0).unwrap();
//! let from = 1_730_000_000_i64;
//! let schedule = PassSchedule::build(&[entry], from, 24.0).unwrap();
//!
//! // The schedule IS a contact plan, ready for SatelliteGateway or a file:
//! let plan = schedule.contact_plan();
//! std::fs::write("passes.txt", plan.to_text()).unwrap();
//!
//! // ... or drive the contacts directly:
//! let node = Arc::new(Mutex::new(
//!     Node::open(1, &".dtn-link/dtn.db".into(), Strategy::Epidemic).unwrap()));
//! let scheduler = PassScheduler::new(schedule, node, None);
//! // scheduler.run(dtn_gateway::now_unix, |s| std::thread::sleep(
//! //     std::time::Duration::from_secs(s.min(60))));
//! ```
//!
//! Honest scope: a schedule is a snapshot built from the element sets
//! given to it — regenerate it from a fresh TLE (see `tle_feed` for
//! automated fetching) for horizons beyond a few days, exactly as for
//! the raw contact plans. The scheduler contacts the peers the schedule
//! names; it does not create transports of its own, so every contact
//! rides the same wire protocol and security stack as before.

use crate::tle::{GroundStation, Predictor, Tle};
use crate::{ContactPlan, PlannedContact};
use dtn_core::Node;
use dtn_daemon::SecurityCtx;
use std::sync::{Arc, Mutex};

/// One planned satellite entry: a validated element set, the ground
/// station it passes over and the peer address its ground station
/// listens on.
#[derive(Debug, Clone)]
pub struct SatPass {
    pub tle: Tle,
    pub station: GroundStation,
    /// `host:port` of the ground station's DTN listener.
    pub addr: String,
}

impl SatPass {
    /// Parse the element-set text and validate the station geometry.
    pub fn new(
        tle_text: &str,
        addr: impl Into<String>,
        lat_deg: f64,
        lon_deg: f64,
        min_elevation_deg: f64,
    ) -> Result<SatPass, String> {
        let tle = Tle::parse(tle_text)?;
        let station = GroundStation {
            lat_deg,
            lon_deg,
            alt_km: 0.0,
            min_elevation_deg,
        };
        Ok(SatPass {
            tle,
            station,
            addr: addr.into(),
        })
    }
}

/// One scheduled contact window from the merged fleet schedule
/// (inclusive start, exclusive end — the ContactPlan convention).
#[derive(Debug, Clone, PartialEq)]
pub struct ScheduledPass {
    /// Ground-station address contacted during this window.
    pub addr: String,
    /// NORAD id of the satellite this window was predicted for.
    pub norad_id: u32,
    pub start: u64,
    pub end: u64,
    /// Topocentric maximum elevation over the station, degrees.
    pub max_elevation_deg: f64,
}

impl ScheduledPass {
    /// Available transfer time in seconds.
    pub fn duration_s(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_open(&self, now: u64) -> bool {
        now >= self.start && now < self.end
    }
}

/// What the scheduler should do right now.
#[derive(Debug, Clone, PartialEq)]
pub enum ScheduleAction {
    /// At least one window is open — contact these addresses.
    Contact(Vec<String>),
    /// Sleep this many seconds until the next pass opens.
    Wait(u64),
    /// Every scheduled pass is over.
    Idle,
}

/// A merged multi-satellite pass schedule over one horizon, built by
/// the validated SGP4/SDP4 predictor. Passes are ordered by start
/// time and never overlap *within one satellite*; windows from
/// different satellites may legitimately overlap (different ground
/// stations dial independently).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PassSchedule {
    /// Schedule horizon start (unix seconds).
    pub from: u64,
    /// Horizon length in hours, as requested at build time.
    pub hours: f64,
    pub passes: Vec<ScheduledPass>,
}

impl PassSchedule {
    /// Build the merged schedule: run the full predictor for every
    /// entry over `[from, from + hours*3600)` and collect the windows.
    /// Fails closed on an empty fleet, a non-positive horizon, an
    /// unparsable element set or an invalid station.
    pub fn build(entries: &[SatPass], from_unix: i64, hours: f64) -> Result<PassSchedule, String> {
        if entries.is_empty() {
            return Err("no satellite entries in the pass plan".into());
        }
        if !(hours > 0.0) {
            return Err(format!("horizon must be positive hours, got {hours}"));
        }
        let mut passes = Vec::new();
        for entry in entries {
            let predictor = Predictor::new(&entry.tle, &entry.station)?;
            for pass in predictor.passes_between(from_unix, hours) {
                passes.push(ScheduledPass {
                    addr: entry.addr.clone(),
                    norad_id: entry.tle.norad_id,
                    start: pass.start,
                    end: pass.end,
                    max_elevation_deg: pass.max_elevation_deg,
                });
            }
        }
        passes.sort_by_key(|p| (p.start, p.end, p.addr.clone()));
        Ok(PassSchedule {
            from: from_unix.max(0) as u64,
            hours,
            passes,
        })
    }

    /// The schedule as a ready-to-run `ContactPlan` — one windowed
    /// contact per predicted pass, byte-compatible with the plan files
    /// the satellite gateway already consumes.
    pub fn contact_plan(&self) -> ContactPlan {
        ContactPlan {
            contacts: self
                .passes
                .iter()
                .map(|p| PlannedContact::windowed(&p.addr, p.start, p.end))
                .collect(),
        }
    }

    /// Addresses with an open window at `now` (de-duplicated, in
    /// first-appearance order).
    pub fn open_addrs(&self, now: u64) -> Vec<String> {
        let mut addrs: Vec<String> = Vec::new();
        for p in &self.passes {
            if p.is_open(now) && !addrs.contains(&p.addr) {
                addrs.push(p.addr.clone());
            }
        }
        addrs
    }

    /// Next scheduler event at or after `now`: the end of an open
    /// window, or the start of a future one. `None` when the schedule
    /// is exhausted.
    pub fn next_event(&self, now: u64) -> Option<u64> {
        self.passes
            .iter()
            .filter_map(|p| {
                if p.is_open(now) {
                    Some(p.end)
                } else if p.start > now {
                    Some(p.start)
                } else {
                    None
                }
            })
            .min()
    }

    /// The scheduling decision at `now`.
    pub fn action(&self, now: u64) -> ScheduleAction {
        let open = self.open_addrs(now);
        if !open.is_empty() {
            return ScheduleAction::Contact(open);
        }
        match self.next_event(now) {
            Some(t) => ScheduleAction::Wait(t.saturating_sub(now)),
            None => ScheduleAction::Idle,
        }
    }

    /// Human-readable schedule table for the CLI.
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "Scheduled {} pass(es) over {:.1} h from unix {}:\n",
            self.passes.len(),
            self.hours,
            self.from
        );
        for (i, p) in self.passes.iter().enumerate() {
            let dur = p.duration_s();
            out.push_str(&format!(
                "{:>3}. NORAD {} -> {:<24} {}..{}  window {}s  max-elev {:.1} deg\n",
                i + 1,
                p.norad_id,
                p.addr,
                p.start,
                p.end,
                dur,
                p.max_elevation_deg
            ));
        }
        out
    }
}

/// Drives real gateway contacts against a [`PassSchedule`]: during an
/// open window it contacts every scheduled ground station (failures
/// isolated — one dead station never blocks the rest of the pass),
/// between windows it reports how long to wait. The contacts are the
/// ordinary `dtn_gateway::contact` TCPCL-lite exchange with the
/// optional security stack, so nothing about the wire changes.
pub struct PassScheduler {
    schedule: PassSchedule,
    node: Arc<Mutex<Node>>,
    sec: Option<SecurityCtx>,
}

impl PassScheduler {
    pub fn new(schedule: PassSchedule, node: Arc<Mutex<Node>>, sec: Option<SecurityCtx>) -> Self {
        PassScheduler { schedule, node, sec }
    }

    pub fn schedule(&self) -> &PassSchedule {
        &self.schedule
    }

    /// Contact every peer whose window is open at `now`. Returns the
    /// successful contact reports; failures are isolated and skipped
    /// (the next window retries, dedup prevents double delivery).
    pub fn step(&self, now: u64) -> Vec<crate::ContactReport> {
        let mut reports = Vec::new();
        for addr in self.schedule.open_addrs(now) {
            match crate::contact(&self.node, self.sec.as_ref(), &addr) {
                Ok(report) => {
                    println!(
                        "[pass-plan] contact with {} ok ({} inbound, {} sent)",
                        addr, report.inbound, report.sent
                    );
                    reports.push(report);
                }
                Err(e) => {
                    eprintln!("[pass-plan] contact with {addr} failed: {e}");
                }
            }
        }
        reports
    }

    /// Blocking driver with injectable clock and sleep, so tests stay
    /// deterministic and a deployment can pick any pacing. Runs until
    /// the schedule is exhausted; returns the number of successful
    /// contacts. The `sleep` closure receives the seconds the schedule
    /// wants to wait (at least 1); `clock` returns the current unix
    /// time.
    pub fn run(&self, clock: impl Fn() -> u64, sleep: impl Fn(u64)) -> usize {
        let mut contacts = 0;
        loop {
            let now = clock();
            match self.schedule.action(now) {
                ScheduleAction::Contact(_) => {
                    contacts += self.step(now).len();
                    // Leave the window before re-evaluating, so a live
                    // pass is not busy-looped.
                    let now = clock();
                    match self.schedule.next_event(now) {
                        Some(t) => sleep(t.saturating_sub(now).max(1)),
                        None => break,
                    }
                }
                ScheduleAction::Wait(s) => sleep(s.max(1)),
                ScheduleAction::Idle => break,
            }
        }
        contacts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtn_bpv7::Eid;
    use dtn_routing::Strategy;
    use std::net::TcpListener;

    const SUNSYNC_TLE: &str = "FAKE-SUNSYNC\n\
        1 40123U 20001A   24300.51782528  .00016717  00000+0  30777-3 0  9993\n\
        2 40123  97.8000 208.9163 0006317  69.9862 290.2588 15.00000000000000\n";

    const LEO_TLE: &str = "FAKE-LEO\n\
        1 40200U 20001A   24300.51782528  .00016717  00000+0  30777-3 0  9994\n\
        2 40200  51.6400 100.0000 0006317  69.9862 290.2588 15.50000000000000\n";

    const FROM: i64 = 1_730_000_000;

    fn sunsync_entry(addr: &str) -> SatPass {
        SatPass::new(SUNSYNC_TLE, addr, 51.0, -1.0, 10.0).unwrap()
    }

    fn mem_node(number: u64) -> Arc<Mutex<Node>> {
        Arc::new(Mutex::new(
            Node::open(number, &std::path::PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ))
    }

    #[test]
    fn schedule_matches_the_predictor_and_is_ordered() {
        let entry = sunsync_entry("gs.example.net:4556");
        let schedule = PassSchedule::build(&[entry.clone()], FROM, 24.0).unwrap();
        assert!(!schedule.passes.is_empty(), "sun-sync over lat 51N has passes");

        // Every window is exactly the predictor's window for that pass.
        let predictor = Predictor::new(&entry.tle, &entry.station).unwrap();
        let predicted = predictor.passes_between(FROM, 24.0);
        assert_eq!(schedule.passes.len(), predicted.len());
        for (s, p) in schedule.passes.iter().zip(&predicted) {
            assert_eq!(s.start, p.start);
            assert_eq!(s.end, p.end);
            assert_eq!(s.norad_id, 40123);
            assert_eq!(s.addr, "gs.example.net:4556");
        }
        // Ordered by start; within one satellite windows never overlap.
        for pair in schedule.passes.windows(2) {
            assert!(pair[0].start <= pair[1].start);
            assert!(pair[0].end <= pair[1].start, "windows never overlap");
        }
        for p in &schedule.passes {
            assert!(p.duration_s() >= 1 && p.duration_s() <= 1_200);
            assert!(p.max_elevation_deg >= 10.0);
        }
    }

    #[test]
    fn build_fails_closed_on_bad_input() {
        assert!(PassSchedule::build(&[], FROM, 24.0).is_err(), "empty fleet");
        let entry = sunsync_entry("gs.example.net:4556");
        assert!(PassSchedule::build(&[entry.clone()], FROM, 0.0).is_err(), "zero horizon");
        assert!(PassSchedule::build(&[entry.clone()], FROM, -5.0).is_err(), "negative horizon");
        // Unparsable element set.
        let bad = SatPass::new("no elements here", "gs:4556", 51.0, -1.0, 10.0).unwrap_err();
        assert!(bad.contains("element"), "propagates the TLE error: {bad}");
        // Invalid station geometry.
        let bad_station = SatPass::new(SUNSYNC_TLE, "gs:4556", 95.0, 0.0, 10.0).unwrap();
        assert!(PassSchedule::build(&[bad_station], FROM, 24.0).is_err());
    }

    #[test]
    fn contact_plan_roundtrips_through_the_text_format() {
        let entry = sunsync_entry("gs.example.net:4556");
        let schedule = PassSchedule::build(&[entry.clone()], FROM, 24.0).unwrap();
        let plan = schedule.contact_plan();
        let again = ContactPlan::parse(&plan.to_text()).unwrap();
        assert_eq!(plan, again);
        // Identical to what the predictor's plan bridge produces.
        let predictor = Predictor::new(&entry.tle, &entry.station).unwrap();
        assert_eq!(plan, predictor.to_contact_plan("gs.example.net:4556", FROM, 24.0));
    }

    #[test]
    fn action_states_follow_the_windows() {
        let entry = sunsync_entry("gs.example.net:4556");
        let schedule = PassSchedule::build(&[entry], FROM, 24.0).unwrap();
        let first = schedule.passes[0].clone();
        let last = schedule.passes.last().unwrap().clone();

        // Before the first pass: wait exactly until it opens.
        let before = FROM as u64;
        match schedule.action(before) {
            ScheduleAction::Wait(s) => assert_eq!(first.start - before, s),
            other => panic!("expected Wait before the first pass, got {other:?}"),
        }
        assert!(schedule.open_addrs(before).is_empty());

        // Inside the first window: contact, once (deduped).
        let mid = first.start + first.duration_s() / 2;
        assert_eq!(
            schedule.action(mid),
            ScheduleAction::Contact(vec!["gs.example.net:4556".to_string()])
        );

        // After the last window: idle.
        assert_eq!(schedule.action(last.end + 1), ScheduleAction::Idle);
        assert_eq!(schedule.next_event(last.end + 1), None);
    }

    #[test]
    fn multi_satellite_schedule_merges_and_keeps_every_entry() {
        let a = sunsync_entry("gs-a.example.net:4556");
        let b = SatPass::new(LEO_TLE, "gs-b.example.net:4556", 52.52, 13.40, 10.0).unwrap();
        let schedule = PassSchedule::build(&[a, b], FROM, 48.0).unwrap();

        let a_windows = schedule
            .passes
            .iter()
            .filter(|p| p.norad_id == 40123)
            .count();
        let b_windows = schedule
            .passes
            .iter()
            .filter(|p| p.norad_id == 40200)
            .count();
        assert!(a_windows > 0 && b_windows > 0, "both satellites contribute");
        assert_eq!(a_windows + b_windows, schedule.passes.len());

        // Fully ordered across satellites.
        for pair in schedule.passes.windows(2) {
            assert!(pair[0].start <= pair[1].start);
        }
        // open_addrs dedups a satellite that has two windows open at once
        // (impossible within one orbit, but the invariant must hold).
        let now = schedule.passes[0].start + 1;
        let open = schedule.open_addrs(now);
        let unique: std::collections::HashSet<&String> = open.iter().collect();
        assert_eq!(open.len(), unique.len());
    }

    #[test]
    fn scheduler_delivers_over_real_tcp_inside_a_predicted_window() {
        // Real ground-station peer on loopback.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let far = mem_node(2);
        let srv = far.clone();
        std::thread::spawn(move || {
            // Serve one contact per accepted connection, a few is enough.
            for _ in 0..4 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = dtn_daemon::exchange(&srv, None, &mut stream);
                }
            }
        });

        let entry = sunsync_entry(&format!("127.0.0.1:{port}"));
        let schedule = PassSchedule::build(&[entry], FROM, 48.0).unwrap();
        assert!(!schedule.passes.is_empty());

        let local = mem_node(1);
        local
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"queued for the pass".to_vec(), 3_600)
            .unwrap();

        let scheduler = PassScheduler::new(schedule.clone(), local.clone(), None);

        // Outside any window: nothing to do, nothing dialled.
        assert!(scheduler.step(FROM as u64).is_empty());
        assert_eq!(far.lock().unwrap().inbox().unwrap().len(), 0);

        // Inside the first predicted window: a real contact carries
        // the queued bundle to the ground station.
        let first = &schedule.passes[0];
        let reports = scheduler.step(first.start + first.duration_s() / 2);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].sent, 1);
        assert_eq!(far.lock().unwrap().inbox().unwrap().len(), 1);
    }

    #[test]
    fn scheduler_failure_inside_a_window_is_isolated() {
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port();
        drop(dead);

        let entry = sunsync_entry(&format!("127.0.0.1:{port}"));
        let schedule = PassSchedule::build(&[entry], FROM, 48.0).unwrap();
        let scheduler = PassScheduler::new(schedule, mem_node(1), None);
        let first = scheduler.schedule().passes[0].clone();
        assert!(scheduler.step(first.start + 1).is_empty(), "dead station reported, not fatal");
    }

    #[test]
    fn run_driver_performs_the_contact_at_each_pass() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let far = mem_node(2);
        let srv = far.clone();
        std::thread::spawn(move || {
            for _ in 0..16 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = dtn_daemon::exchange(&srv, None, &mut stream);
                }
            }
        });

        let entry = sunsync_entry(&format!("127.0.0.1:{port}"));
        let schedule = PassSchedule::build(&[entry], FROM, 24.0).unwrap();
        let expected = schedule.passes.len();
        assert!(expected >= 1);

        let local = mem_node(1);
        local
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"ride the pass".to_vec(), 3_600)
            .unwrap();

        let scheduler = PassScheduler::new(schedule, local, None);
        // Scripted clock: sleep(t) jumps the clock forward, exactly
        // like a perfect real-time driver.
        let clock_cell = std::sync::Mutex::new(FROM as u64);
        let contacts = scheduler.run(
            || *clock_cell.lock().unwrap(),
            |s| {
                *clock_cell.lock().unwrap() += s;
            },
        );
        assert_eq!(contacts, expected, "one successful contact per scheduled pass");
        assert_eq!(far.lock().unwrap().inbox().unwrap().len(), expected);
    }

    #[test]
    fn run_driver_terminates_when_the_schedule_is_exhausted() {
        // No listener at all: every contact attempt fails isolated and
        // the driver still walks the whole schedule and stops.
        let entry = sunsync_entry("203.0.113.7:4556");
        let schedule = PassSchedule::build(&[entry], FROM, 24.0).unwrap();
        let scheduler = PassScheduler::new(schedule, mem_node(1), None);
        let clock_cell = std::sync::Mutex::new(FROM as u64);
        let contacts = scheduler.run(
            || *clock_cell.lock().unwrap(),
            |s| {
                *clock_cell.lock().unwrap() += s;
            },
        );
        assert_eq!(contacts, 0, "no listener: no successful contacts");
    }

    #[test]
    fn render_text_lists_every_pass() {
        let entry = sunsync_entry("gs.example.net:4556");
        let schedule = PassSchedule::build(&[entry], FROM, 24.0).unwrap();
        let text = schedule.render_text();
        assert!(text.contains("Scheduled"), "{text}");
        assert!(text.contains("40123"), "carries the NORAD id: {text}");
        assert!(text.contains("gs.example.net:4556"));
        assert_eq!(text.lines().count(), schedule.passes.len() + 1);
    }
}

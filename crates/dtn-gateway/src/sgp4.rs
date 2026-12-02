//! SGP4 near-earth propagation (Phase 34) — the full Simplified
//! General Perturbations model for close-earth orbits, ported from
//! the canonical Vallado/Crawford/Hujsak/Kelso 2006 formulation (the
//! Spacetrack Report #3 revision, WGS-72 constants) as distributed in
//! the reference python-sgp4 propagation.py.
//!
//! Compared with the mean-element model in the tle module this adds
//! the pieces that actually move a pass schedule:
//!
//! * Brouwer mean-element recovery: the Kozai mean motion of the
//!   element set is un-Kozai'd into the Brouwer mean motion and
//!   semi-major axis,
//! * the secular J2/J4 rates of the mean anomaly, the argument of
//!   perigee and the ascending node,
//! * atmospheric drag: the B* term drives the full cc1..cc5 / d2..d4
//!   / t2..t5 coefficient chain (secular semi-major-axis decay,
//!   eccentricity decay and the mean-anomaly drag acceleration,
//!   including the omgcof/xmcof/delmo terms),
//! * the complete short-periodic correction block for position and
//!   velocity, with Kepler's equation solved on the eccentricity
//!   vector by the damped Newton iteration of the reference code.
//!
//! Units are the SGP4 convention: minutes since the element epoch in,
//! position in km and velocity in km/s out, TEME frame (the pass
//! predictor rotates to earth-fixed by GMST as before).
//!
//! Honest scope: near-earth only. An element set whose period reaches
//! 225 minutes (mean motion at or below 6.4 rev/day, e.g. GEO) needs
//! the SDP4 deep-space terms (lunar-solar periodics, earth
//! resonance); those are not modeled here, and Sgp4::new rejects such
//! element sets rather than mispredicting them. The pass predictor
//! keeps its mean-element model as the fallback for exactly those
//! orbits.

use crate::tle::Tle;
use std::f64::consts::PI;

/// WGS-72 Kepler constant (sqrt of mu / Re^3), rad^(2/3)/min.
const XKE: f64 = 0.074_366_916_1;
/// WGS-72 earth equatorial radius (km).
const RE_KM: f64 = 6_378.135;
/// WGS-72 gravitational parameter (km^3/s^2), used by the tests.
const MU_KM3_S2: f64 = 398_600.8;
const J2: f64 = 1.082_616e-3;
const J3: f64 = -2.538_81e-6;
const J4: f64 = -1.655_97e-6;
const J3OJ2: f64 = J3 / J2;
const TWO_PI: f64 = 2.0 * PI;
const X2O3: f64 = 2.0 / 3.0;
/// Orbits with a period of 225 minutes or more need SDP4.
const DEEP_SPACE_PERIOD_MIN: f64 = 225.0;

/// A validated near-earth SGP4 propagator for one element set.
#[derive(Debug, Clone)]
pub struct Sgp4 {
    // Element-set means (radians, rad/min).
    no_unkozai: f64,
    ecco: f64,
    inclo: f64,
    argpo: f64,
    mo: f64,
    nodeo: f64,
    bstar: f64,
    epoch_unix: f64,
    // Perigee below 220 km switches to the simplified drag path.
    isimp: bool,
    eta: f64,
    omgcof: f64,
    xmcof: f64,
    delmo: f64,
    sinmao: f64,
    cc1: f64,
    cc4: f64,
    cc5: f64,
    d2: f64,
    d3: f64,
    d4: f64,
    t2cof: f64,
    t3cof: f64,
    t4cof: f64,
    t5cof: f64,
    nodecf: f64,
    mdot: f64,
    argpdot: f64,
    nodedot: f64,
    x1mth2: f64,
    x7thm1: f64,
    xlcof: f64,
    aycof: f64,
    con41: f64,
    /// Brouwer mean semi-major axis at the epoch (km).
    pub mean_semi_major_axis_km: f64,
}

impl Sgp4 {
    /// Build the propagator for a parsed element set. Deep-space
    /// element sets (period >= 225 minutes) are rejected: they need
    /// SDP4, which is not modeled here.
    pub fn new(tle: &Tle) -> Result<Sgp4, String> {
        if tle.mean_motion_rev_per_day <= 0.0 {
            return Err("mean motion must be positive".into());
        }
        let no_kozai = tle.mean_motion_rev_per_day * TWO_PI / 1440.0;
        let inclo = tle.inclination_deg * PI / 180.0;
        let argpo = tle.arg_perigee_deg * PI / 180.0;
        let mo = tle.mean_anomaly_deg * PI / 180.0;
        let nodeo = tle.raan_deg * PI / 180.0;
        let bstar = tle.bstar;
        let ecco = tle.eccentricity;

        // ---- initl: un-Kozai the mean motion (Brouwer recovery) ----
        let cosio = inclo.cos();
        let cosio2 = cosio * cosio;
        let sinio = inclo.sin();
        let eccsq = ecco * ecco;
        let omeosq = 1.0 - eccsq;
        if omeosq <= 0.0 {
            return Err(format!("eccentricity {ecco} is not below 1"));
        }
        let rteosq = omeosq.sqrt();
        let ak = (XKE / no_kozai).powf(X2O3);
        let d1 = 0.75 * J2 * (3.0 * cosio2 - 1.0) / (rteosq * omeosq);
        let mut del = d1 / (ak * ak);
        let adel = ak * (1.0 - del * del - del * (1.0 / 3.0 + 134.0 * del * del / 81.0));
        del = d1 / (adel * adel);
        let no_unkozai = no_kozai / (1.0 + del);
        if no_unkozai <= 0.0 {
            return Err("the un-Kozai'd mean motion is not positive".into());
        }
        let period_min = TWO_PI / no_unkozai;
        if period_min >= DEEP_SPACE_PERIOD_MIN {
            return Err(format!(
                "period {period_min:.0} min >= 225 min: deep-space orbits need SDP4, \
                 which is not modeled"
            ));
        }
        let ao = (XKE / no_unkozai).powf(X2O3);
        let po = ao * omeosq;
        let con42 = 1.0 - 5.0 * cosio2;
        let con41 = 3.0 * cosio2 - 1.0;
        let posq = po * po;
        let rp = ao * (1.0 - ecco);

        // ---- sgp4init, near-earth branch ----
        let ss = 78.0 / RE_KM + 1.0;
        let qzms2t_temp = (120.0 - 78.0) / RE_KM;
        let qzms2t = qzms2t_temp * qzms2t_temp * qzms2t_temp * qzms2t_temp;
        let isimp = rp < 220.0 / RE_KM + 1.0;
        let mut sfour = ss;
        let mut qzms24 = qzms2t;
        let perige = (rp - 1.0) * RE_KM;
        if perige < 156.0 {
            // For perigees below 156 km, s and qoms2t are altered.
            sfour = (perige - 78.0).max(20.0);
            let q = (120.0 - sfour) / RE_KM;
            qzms24 = q * q * q * q;
            sfour = sfour / RE_KM + 1.0;
        }
        let pinvsq = 1.0 / posq;
        let tsi = 1.0 / (ao - sfour);
        let eta = ao * ecco * tsi;
        let etasq = eta * eta;
        let eeta = ecco * eta;
        let psisq = (1.0 - etasq).abs();
        let coef = qzms24 * tsi.powi(4);
        let coef1 = coef / psisq.powf(3.5);
        let cc2 = coef1
            * no_unkozai
            * (ao * (1.0 + 1.5 * etasq + eeta * (4.0 + etasq))
                + 0.375 * J2 * tsi / psisq * con41 * (8.0 + 3.0 * etasq * (8.0 + etasq)));
        let cc1 = bstar * cc2;
        let cc3 = if ecco > 1.0e-4 {
            -2.0 * coef * tsi * J3OJ2 * no_unkozai * sinio / ecco
        } else {
            0.0
        };
        let x1mth2 = 1.0 - cosio2;
        let cc4 = 2.0
            * no_unkozai
            * coef1
            * ao
            * omeosq
            * (eta * (2.0 + 0.5 * etasq) + ecco * (0.5 + 2.0 * etasq)
                - J2 * tsi / (ao * psisq)
                    * (-3.0 * con41 * (1.0 - 2.0 * eeta + etasq * (1.5 - 0.5 * eeta))
                        + 0.75
                            * x1mth2
                            * (2.0 * etasq - eeta * (1.0 + etasq))
                            * (2.0 * argpo).cos()));
        let cc5 = 2.0 * coef1 * ao * omeosq * (1.0 + 2.75 * (etasq + eeta) + eeta * etasq);
        let cosio4 = cosio2 * cosio2;
        let temp1 = 1.5 * J2 * pinvsq * no_unkozai;
        let temp2 = 0.5 * temp1 * J2 * pinvsq;
        let temp3 = -0.46875 * J4 * pinvsq * pinvsq * no_unkozai;
        let mdot = no_unkozai
            + 0.5 * temp1 * rteosq * con41
            + 0.0625 * temp2 * rteosq * (13.0 - 78.0 * cosio2 + 137.0 * cosio4);
        let argpdot = -0.5 * temp1 * con42
            + 0.0625 * temp2 * (7.0 - 114.0 * cosio2 + 395.0 * cosio4)
            + temp3 * (3.0 - 36.0 * cosio2 + 49.0 * cosio4);
        let xhdot1 = -temp1 * cosio;
        let nodedot = xhdot1
            + (0.5 * temp2 * (4.0 - 19.0 * cosio2) + 2.0 * temp3 * (3.0 - 7.0 * cosio2)) * cosio;
        let omgcof = bstar * cc3 * argpo.cos();
        let xmcof = if ecco > 1.0e-4 {
            -X2O3 * coef * bstar / eeta
        } else {
            0.0
        };
        let nodecf = 3.5 * omeosq * xhdot1 * cc1;
        let t2cof = 1.5 * cc1;
        let xlcof = if (cosio + 1.0).abs() > 1.5e-12 {
            -0.25 * J3OJ2 * sinio * (3.0 + 5.0 * cosio) / (1.0 + cosio)
        } else {
            -0.25 * J3OJ2 * sinio * (3.0 + 5.0 * cosio) / 1.5e-12
        };
        let aycof = -0.5 * J3OJ2 * sinio;
        let delmo = (1.0 + eta * mo.cos()).powi(3);
        let sinmao = mo.sin();
        let x7thm1 = 7.0 * cosio2 - 1.0;
        let (d2, d3, d4, t3cof, t4cof, t5cof) = if isimp {
            (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        } else {
            let cc1sq = cc1 * cc1;
            let d2 = 4.0 * ao * tsi * cc1sq;
            let temp = d2 * tsi * cc1 / 3.0;
            let d3 = (17.0 * ao + sfour) * temp;
            let d4 = 0.5 * temp * ao * tsi * (221.0 * ao + 31.0 * sfour) * cc1;
            let t3cof = d2 + 2.0 * cc1sq;
            let t4cof = 0.25 * (3.0 * d3 + cc1 * (12.0 * d2 + 10.0 * cc1sq));
            let t5cof = 0.2
                * (3.0 * d4 + 12.0 * cc1 * d3 + 6.0 * d2 * d2 + 15.0 * cc1sq * (2.0 * d2 + cc1sq));
            (d2, d3, d4, t3cof, t4cof, t5cof)
        };
        Ok(Sgp4 {
            no_unkozai,
            ecco,
            inclo,
            argpo,
            mo,
            nodeo,
            bstar,
            epoch_unix: tle.epoch_unix,
            isimp,
            eta,
            omgcof,
            xmcof,
            delmo,
            sinmao,
            cc1,
            cc4,
            cc5,
            d2,
            d3,
            d4,
            t2cof,
            t3cof,
            t4cof,
            t5cof,
            nodecf,
            mdot,
            argpdot,
            nodedot,
            x1mth2,
            x7thm1,
            xlcof,
            aycof,
            con41,
            mean_semi_major_axis_km: ao * RE_KM,
        })
    }

    /// Propagate `minutes` from the element-set epoch. Returns the
    /// TEME position (km) and velocity (km/s). Fails hard instead of
    /// guessing when the propagation leaves the modeled domain
    /// (non-positive mean motion, eccentricity out of range, negative
    /// semi-latus rectum, or a decayed orbit).
    pub fn propagate(&self, minutes: f64) -> Result<([f64; 3], [f64; 3]), String> {
        let t = minutes;
        // ---- update for secular gravity and atmospheric drag ----
        let xmdf = self.mo + self.mdot * t;
        let argpdf = self.argpo + self.argpdot * t;
        let nodedf = self.nodeo + self.nodedot * t;
        let mut argpm = argpdf;
        let mut mm = xmdf;
        let t2 = t * t;
        let nodem = nodedf + self.nodecf * t2;
        let mut tempa = 1.0 - self.cc1 * t;
        let mut tempe = self.bstar * self.cc4 * t;
        let mut templ = self.t2cof * t2;
        if !self.isimp {
            let delomg = self.omgcof * t;
            let delmtemp = 1.0 + self.eta * xmdf.cos();
            let delm = self.xmcof * (delmtemp * delmtemp * delmtemp - self.delmo);
            let temp = delomg + delm;
            mm = xmdf + temp;
            argpm = argpdf - temp;
            let t3 = t2 * t;
            let t4 = t3 * t;
            tempa = tempa - self.d2 * t2 - self.d3 * t3 - self.d4 * t4;
            tempe = tempe + self.bstar * self.cc5 * (mm.sin() - self.sinmao);
            templ = templ + self.t3cof * t3 + t4 * (self.t4cof + t * self.t5cof);
        }
        let mut em = self.ecco;
        let am = (XKE / self.no_unkozai).powf(X2O3) * tempa * tempa;
        let nm = XKE / am.powf(1.5);
        if nm <= 0.0 {
            return Err("the propagated mean motion is not positive".into());
        }
        em -= tempe;
        if em >= 1.0 || em < -0.001 {
            return Err(format!("the propagated eccentricity {em} is out of range"));
        }
        if em < 1.0e-6 {
            em = 1.0e-6;
        }
        let mm = mm + self.no_unkozai * templ;
        let xlm = mm + argpm + nodem;
        let nodem = nodem.rem_euclid(TWO_PI);
        let argpm = argpm.rem_euclid(TWO_PI);
        let xlm = xlm.rem_euclid(TWO_PI);
        let mm = (xlm - argpm - nodem).rem_euclid(TWO_PI);

        // ---- long-period periodics ----
        let axnl = em * argpm.cos();
        let temp = 1.0 / (am * (1.0 - em * em));
        let aynl = em * argpm.sin() + temp * self.aycof;
        let xl = mm + argpm + nodem + temp * self.xlcof * axnl;
        let u = (xl - nodem).rem_euclid(TWO_PI);

        // ---- solve Kepler's equation (damped Newton on the
        //      eccentricity vector) ----
        let mut eo1 = u;
        let mut tem5 = 9999.9;
        let mut ktr = 1;
        while tem5.abs() >= 1.0e-12 && ktr <= 10 {
            let s = eo1.sin();
            let c = eo1.cos();
            tem5 = 1.0 - c * axnl - s * aynl;
            tem5 = (u - aynl * c + axnl * s - eo1) / tem5;
            if tem5.abs() >= 0.95 {
                tem5 = if tem5 > 0.0 { 0.95 } else { -0.95 };
            }
            eo1 += tem5;
            ktr += 1;
        }
        let sineo1 = eo1.sin();
        let coseo1 = eo1.cos();

        // ---- short-period preliminary quantities ----
        let ecose = axnl * coseo1 + aynl * sineo1;
        let esine = axnl * sineo1 - aynl * coseo1;
        let el2 = axnl * axnl + aynl * aynl;
        let pl = am * (1.0 - el2);
        if pl < 0.0 {
            return Err("the semi-latus rectum is negative".into());
        }
        let rl = am * (1.0 - ecose);
        let rdotl = am.sqrt() * esine / rl;
        let rvdotl = pl.sqrt() / rl;
        let betal = (1.0 - el2).sqrt();
        let temp = esine / (1.0 + betal);
        let sinu = am / rl * (sineo1 - aynl - axnl * temp);
        let cosu = am / rl * (coseo1 - axnl + aynl * temp);
        let mut su = sinu.atan2(cosu);
        let sin2u = (cosu + cosu) * sinu;
        let cos2u = 1.0 - 2.0 * sinu * sinu;
        let temp = 1.0 / pl;
        let temp1 = 0.5 * J2 * temp;
        let temp2 = temp1 * temp;

        // ---- update for short-period periodics ----
        let sinim = self.inclo.sin();
        let cosim = self.inclo.cos();
        let mrt = rl * (1.0 - 1.5 * temp2 * betal * self.con41) + 0.5 * temp1 * self.x1mth2 * cos2u;
        su -= 0.25 * temp2 * self.x7thm1 * sin2u;
        let xnode = nodem + 1.5 * temp2 * cosim * sin2u;
        let xinc = self.inclo + 1.5 * temp2 * cosim * sinim * cos2u;
        let mvt = rdotl - nm * temp1 * self.x1mth2 * sin2u / XKE;
        let rvdot = rvdotl + nm * temp1 * (self.x1mth2 * cos2u + 1.5 * self.con41) / XKE;
        if mrt < 1.0 {
            return Err("the satellite has decayed below the earth surface".into());
        }

        // ---- orientation vectors, position and velocity ----
        let sinsu = su.sin();
        let cossu = su.cos();
        let snod = xnode.sin();
        let cnod = xnode.cos();
        let sini = xinc.sin();
        let cosi = xinc.cos();
        let xmx = -snod * cosi;
        let xmy = cnod * cosi;
        let ux = xmx * sinsu + cnod * cossu;
        let uy = xmy * sinsu + snod * cossu;
        let uz = sini * sinsu;
        let vx = xmx * cossu - cnod * sinsu;
        let vy = xmy * cossu - snod * sinsu;
        let vz = sini * cossu;
        let r = [mrt * RE_KM * ux, mrt * RE_KM * uy, mrt * RE_KM * uz];
        let vkmpersec = RE_KM * XKE / 60.0;
        let v = [
            (mvt * ux + rvdot * vx) * vkmpersec,
            (mvt * uy + rvdot * vy) * vkmpersec,
            (mvt * uz + rvdot * vz) * vkmpersec,
        ];
        Ok((r, v))
    }

    /// TEME position (km) `minutes` from the element-set epoch.
    pub fn position_teme(&self, minutes: f64) -> Result<[f64; 3], String> {
        self.propagate(minutes).map(|(r, _v)| r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tle::Tle;

    const ISS_TLE: &str = "ISS (ZARYA)\n\
        1 25544U 98067A   24300.51782528  .00016717  00000+0  30777-3 0  9993\n\
        2 25544  51.6400 208.9163 0006317  69.9862 290.2588 15.49660025472736\n";

    fn synthetic(norad: u32, inc: f64, mm: f64, bstar: f64) -> Tle {
        Tle {
            name: Some("SYN".into()),
            norad_id: norad,
            epoch_unix: 1_730_000_000.0,
            inclination_deg: inc,
            raan_deg: 0.0,
            arg_perigee_deg: 0.0,
            mean_anomaly_deg: 0.0,
            mean_motion_rev_per_day: mm,
            eccentricity: 0.0,
            bstar,
        }
    }

    fn radius(r: &[f64; 3]) -> f64 {
        (r[0] * r[0] + r[1] * r[1] + r[2] * r[2]).sqrt()
    }

    #[test]
    fn iss_initial_state_matches_the_published_orbit() {
        let sgp = Sgp4::new(&Tle::parse(ISS_TLE).unwrap()).unwrap();
        let (r, v) = sgp.propagate(0.0).unwrap();
        let alt = radius(&r) - RE_KM;
        assert!((380.0..470.0).contains(&alt), "ISS altitude {alt} km");
        let speed = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
        assert!((7.5..7.8).contains(&speed), "ISS speed {speed} km/s");
        // vis-viva: the osculating semi-major axis must sit within a
        // fraction of a percent of the Brouwer mean element.
        let vv = v[0] * v[0] + v[1] * v[1] + v[2] * v[2];
        let a_osc = 1.0 / (2.0 / radius(&r) - vv / MU_KM3_S2);
        assert!(
            (a_osc - sgp.mean_semi_major_axis_km).abs() < 60.0,
            "osculating a = {a_osc} km vs Brouwer mean {} km",
            sgp.mean_semi_major_axis_km
        );
    }

    #[test]
    fn drag_decays_the_orbit_against_a_no_drag_twin() {
        let tle = Tle::parse(ISS_TLE).unwrap();
        let drag = Sgp4::new(&tle).unwrap();
        let mut clean_tle = tle.clone();
        clean_tle.bstar = 0.0;
        let clean = Sgp4::new(&clean_tle).unwrap();
        let mean_r = |sgp: &Sgp4, days: f64| -> f64 {
            let t0 = days * 1440.0;
            let mut sum = 0.0;
            for k in 0..200 {
                let t = t0 + (k as f64 / 200.0) * 5_560.0;
                sum += radius(&sgp.position_teme(t).unwrap());
            }
            sum / 200.0
        };
        let d0 = mean_r(&drag, 0.0);
        let d20 = mean_r(&drag, 20.0);
        let c20 = mean_r(&clean, 20.0);
        assert!(
            d0 - d20 > 1.0,
            "B* must shrink the mean altitude over 20 days: {} km",
            d0 - d20
        );
        assert!(
            d20 < c20 - 1.0,
            "the dragged orbit must sit below the no-drag twin: {d20} vs {c20}"
        );
        assert!(
            d0 - d20 < 50.0,
            "the decay must stay physical: {}",
            d0 - d20
        );
    }

    #[test]
    fn deep_space_element_sets_are_rejected() {
        let geo = synthetic(40000, 0.0, 1.002_737_91, 0.0);
        assert!(
            Sgp4::new(&geo).is_err(),
            "GEO-class periods need SDP4 and must be rejected, not mispredicted"
        );
        assert!(Sgp4::new(&Tle::parse(ISS_TLE).unwrap()).is_ok());
    }

    #[test]
    fn propagation_is_finite_and_error_checked() {
        let sgp = Sgp4::new(&synthetic(40125, 51.6, 15.0, 0.0)).unwrap();
        let period_min = 86_400.0 / 15.0 / 60.0;
        for &f in &[0.0, 0.25, 0.5, 3.5] {
            let (r, v) = sgp.propagate(period_min * f).unwrap();
            for x in r.iter().chain(v.iter()) {
                assert!(
                    x.is_finite(),
                    "position/velocity must stay finite at {f} periods"
                );
            }
        }
    }

    #[test]
    fn very_low_perigee_orbit_uses_the_simplified_drag_path() {
        // Mean motion 16.3 rev/day puts the perigee below 220 km: the
        // isimp branch. It must still propagate sanely.
        let sgp = Sgp4::new(&synthetic(40126, 51.0, 16.3, 1.0e-3)).unwrap();
        let (r, _v) = sgp.propagate(0.0).unwrap();
        let alt = radius(&r) - RE_KM;
        assert!((100.0..300.0).contains(&alt), "altitude {alt} km");
        assert!(
            sgp.propagate(90.0).is_ok(),
            "90 minutes later it must not be decayed"
        );
    }
}

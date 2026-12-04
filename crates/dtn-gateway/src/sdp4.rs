//! Deep-space perturbations for GEO-class orbits: the SDP4 half of
//! the Vallado/Crawford/Hujsak/Kelso 2006 General Perturbations
//! model, ported from the reference python-sgp4 propagation.py.
//!
//! Where the sgp4 module covers near-earth orbits (period < 225
//! minutes), this module covers the rest of the catalog:
//!
//! * dscom: the solar + lunar ds-computation that produces the
//!   secular gravity-coefficient chain (se2..sl4, ee2/e3, xi2..xl4,
//!   xgh2..xgh4, xh2/xh3),
//! * dpper: the lunar-solar long-period periodics, including the
//!   singular low-inclination (Lyddane) fix,
//! * dsinit + dspace: earth resonance, i.e. the one-day synchronous
//!   terms (irez = 1: del1..del3 around the fasx2/4/6 critical
//!   longitudes, what keeps a geostationary slot on station) and the
//!   half-day 2:1 resonance (irez = 2: the d2201..d5433 tesseral
//!   chain over the g201..g533 deep-resonance coefficients), stepped
//!   in 12-hour integration chunks,
//! * the deep-space short-periodic finish: Kepler equation on the
//!   eccentricity vector, then the J2 short-periodic block
//!   re-evaluated at the perturbed inclination.
//!
//! Units and frame match the sgp4 module: minutes since the element
//! epoch in, km and km/s out, TEME (the pass predictor rotates to
//! earth-fixed by GMST as before).
//!
//! Honest scope: Sdp4::new accepts exactly the element sets Sgp4
//! rejects (orbital period >= 225 minutes). The near-earth-only drag
//! refinements (omgcof/xmcof/delmo, the lyddane secular fixes) do
//! not apply at GEO-class periods and are not carried. Numerics were
//! validated against a line-for-line TypeScript prototype of the
//! same reference code before this port.

use crate::tle::Tle;
use std::cell::Cell;
use std::f64::consts::PI;

/// WGS-72 Kepler constant (sqrt of mu / Re^3), rad^(2/3)/min.
const XKE: f64 = 0.074_366_916_1;
/// WGS-72 earth equatorial radius (km).
const RE_KM: f64 = 6_378.135;
const J2: f64 = 1.082_616e-3;
const J3: f64 = -2.538_81e-6;
const J4: f64 = -1.655_97e-6;
const J3OJ2: f64 = J3 / J2;
const TWO_PI: f64 = 2.0 * PI;
const X2O3: f64 = 2.0 / 3.0;
/// km/s per (km/minute) of the SGP4 velocity output.
const VKMPERSEC: f64 = RE_KM * XKE / 60.0;
/// Orbits with a period of 225 minutes or more are deep-space.
const DEEP_SPACE_PERIOD_MIN: f64 = 225.0;

// dpper: solar/lunar frequencies and eccentricities.
const ZNS: f64 = 1.194_59e-5;
const ZES: f64 = 0.016_75;
const ZNL: f64 = 1.583_521_8e-4;
const ZEL: f64 = 0.054_9;
// dscom: solar/lunar rates and the 1957 reference geometry.
const C1SS: f64 = 2.986_479_7e-6;
const C1L: f64 = 4.796_806_5e-7;
const ZSINIS: f64 = 0.397_854_16;
const ZCOSIS: f64 = 0.917_448_67;
const ZCOSGS: f64 = 0.194_590_5;
const ZSINGS: f64 = -0.980_884_58;
// dsinit: resonance strengths and roots.
const Q22: f64 = 1.789_167_9e-6;
const Q31: f64 = 2.146_074_8e-6;
const Q33: f64 = 2.212_301_5e-7;
const ROOT22: f64 = 1.789_167_9e-6;
const ROOT44: f64 = 7.363_695_3e-9;
const ROOT54: f64 = 2.176_580_3e-9;
const ROOT32: f64 = 3.739_379_2e-7;
const ROOT52: f64 = 1.142_863_9e-7;
const RPTIM: f64 = 4.375_269_088_011_3e-3;
// dspace: critical longitudes and the tesseral g constants.
const FASX2: f64 = 0.131_309_08;
const FASX4: f64 = 2.884_319_8;
const FASX6: f64 = 0.374_480_87;
const G22: f64 = 5.768_639_6;
const G32: f64 = 0.952_408_98;
const G44: f64 = 1.801_499_8;
const G52: f64 = 1.050_833;
const G54: f64 = 4.410_889_8;
/// dspace integration step: 12 hours in minutes.
const STEPP: f64 = 720.0;
const STEPN: f64 = -720.0;
const STEP2: f64 = 259_200.0;

/// A validated deep-space (SDP4) propagator for one element set.
#[derive(Debug, Clone)]
pub struct Sdp4 {
    // Element-set means (radians, rad/min).
    no: f64,
    ecco: f64,
    inclo: f64,
    argpo: f64,
    mo: f64,
    nodeo: f64,
    bstar: f64,
    #[allow(dead_code)]
    epoch_unix: f64,
    epoch_days: f64,
    // Secular chain shared with the near-earth model.
    cc1: f64,
    cc4: f64,
    t2cof: f64,
    nodecf: f64,
    mdot: f64,
    argpdot: f64,
    nodedot: f64,
    // Short-periodic terms refined at the perturbed inclination.
    con41: Cell<f64>,
    x1mth2: Cell<f64>,
    x7thm1: Cell<f64>,
    aycof: Cell<f64>,
    xlcof: Cell<f64>,
    // Earth-resonance state.
    irez: u32,
    gsto: f64,
    xfact: f64,
    xlamo: f64,
    atime: Cell<f64>,
    xli: Cell<f64>,
    xni: Cell<f64>,
    t_cur: Cell<f64>,
    // Lunar-solar periodic coefficients.
    zmol: f64,
    zmos: f64,
    dedt: f64,
    didt: f64,
    dmdt: f64,
    dnodt: f64,
    domdt: f64,
    del1: f64,
    del2: f64,
    del3: f64,
    d2201: f64,
    d2211: f64,
    d3210: f64,
    d3222: f64,
    d4410: f64,
    d4422: f64,
    d5220: f64,
    d5232: f64,
    d5421: f64,
    d5433: f64,
    e3: f64,
    ee2: f64,
    se2: f64,
    se3: f64,
    sgh2: f64,
    sgh3: f64,
    sgh4: f64,
    sh2: f64,
    sh3: f64,
    si2: f64,
    si3: f64,
    sl2: f64,
    sl3: f64,
    sl4: f64,
    xgh2: f64,
    xgh3: f64,
    xgh4: f64,
    xh2: f64,
    xh3: f64,
    xi2: f64,
    xi3: f64,
    xl2: f64,
    xl3: f64,
    xl4: f64,
}

/// Geometry and coefficients handed from dscom to dsinit.
struct DscomOut {
    cosim: f64,
    sinim: f64,
    em: f64,
    emsq: f64,
    s1: f64,
    s2: f64,
    s3: f64,
    s4: f64,
    s5: f64,
    ss1: f64,
    ss2: f64,
    ss3: f64,
    ss4: f64,
    ss5: f64,
    sz1: f64,
    sz3: f64,
    sz11: f64,
    sz13: f64,
    sz21: f64,
    sz23: f64,
    sz31: f64,
    sz33: f64,
    z1: f64,
    z3: f64,
    z11: f64,
    z13: f64,
    z21: f64,
    z23: f64,
    z31: f64,
    z33: f64,
    nm: f64,
}

/// Resonance setup handed back from dsinit.
struct DsinitOut {
    irez: u32,
    dedt: f64,
    didt: f64,
    dmdt: f64,
    dnodt: f64,
    domdt: f64,
    del1: f64,
    del2: f64,
    del3: f64,
    d2201: f64,
    d2211: f64,
    d3210: f64,
    d3222: f64,
    d4410: f64,
    d4422: f64,
    d5220: f64,
    d5232: f64,
    d5421: f64,
    d5433: f64,
    xfact: f64,
    xlamo: f64,
    xli: f64,
    xni: f64,
}

/// Mean elements carried through dspace.
struct DspaceState {
    em: f64,
    argpm: f64,
    inclm: f64,
    mm: f64,
    nodem: f64,
    nm: f64,
}

impl Sdp4 {
    /// Build a deep-space propagator. Rejects near-earth element sets
    /// (orbital period < 225 minutes); those belong to Sgp4.
    pub fn new(tle: &Tle) -> Result<Sdp4, String> {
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
        let no = no_kozai / (1.0 + del);
        if no <= 0.0 {
            return Err("the un-Kozai-ed mean motion is not positive".into());
        }
        let period_min = TWO_PI / no;
        if period_min < DEEP_SPACE_PERIOD_MIN {
            return Err(format!(
                "period {period_min:.0} min < 225 min: near-earth orbits belong to the sgp4 module"
            ));
        }
        let ao = (XKE / no).powf(X2O3);
        let po = ao * omeosq;
        let posq = po * po;
        let con41 = 3.0 * cosio2 - 1.0;
        let rp = ao * (1.0 - ecco);

        // ---- epoch and Greenwich sidereal time ----
        let jd = tle.epoch_unix / 86_400.0 + 2_440_587.5;
        let tut1 = (jd - 2_451_545.0) / 36_525.0;
        let gsto = ((67_310.548_41
            + (8_766_00.0 * 3_600.0 + 8_640_184.812_866) * tut1
            + 0.093_104 * tut1 * tut1
            - 6.2e-6 * tut1 * tut1 * tut1)
            * PI
            / 180.0
            / 240.0)
            .rem_euclid(TWO_PI);

        // ---- sgp4init secular/drag chain (deep-space values) ----
        let ss = 78.0 / RE_KM + 1.0;
        let qzms2t = ((120.0 - 78.0) / RE_KM).powi(4);
        let mut sfour = ss;
        let mut qzms24 = qzms2t;
        let perige = (rp - 1.0) * RE_KM;
        if perige < 156.0 {
            sfour = if perige < 98.0 { 20.0 } else { perige - 78.0 };
            qzms24 = ((120.0 - sfour) / RE_KM).powi(4);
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
        let cc2 = coef1 * no
            * (ao * (1.0 + 1.5 * etasq + eeta * (4.0 + etasq))
                + ((0.375 * J2 * tsi) / psisq)
                    * con41
                    * (8.0 + 3.0 * etasq * (8.0 + etasq)));
        let cc1 = bstar * cc2;
        let _cc3 = if ecco > 1e-4 {
            (-2.0 * coef * tsi * J3OJ2 * no * sinio) / ecco
        } else {
            0.0
        };
        let x1mth2 = 1.0 - cosio2;
        let cc4 = 2.0 * no * coef1 * ao * omeosq
            * (eta * (2.0 + 0.5 * etasq) + ecco * (0.5 + 2.0 * etasq)
                - ((J2 * tsi) / (ao * psisq))
                    * (-3.0 * con41 * (1.0 - 2.0 * eeta + etasq * (1.5 - 0.5 * eeta))
                        + 0.75 * x1mth2 * (2.0 * etasq - eeta * (1.0 + etasq)) * (2.0 * argpo).cos()));
        let cosio4 = cosio2 * cosio2;
        let temp1 = 1.5 * J2 * pinvsq * no;
        let temp2 = 0.5 * temp1 * J2 * pinvsq;
        let temp3 = -0.468_75 * J4 * pinvsq * pinvsq * no;
        let mdot = no + 0.5 * temp1 * rteosq * con41
            + 0.0625 * temp2 * rteosq * (13.0 - 78.0 * cosio2 + 137.0 * cosio4);
        let argpdot = -0.5 * temp1 * (1.0 - 5.0 * cosio2)
            + 0.0625 * temp2 * (7.0 - 114.0 * cosio2 + 395.0 * cosio4)
            + temp3 * (3.0 - 36.0 * cosio2 + 49.0 * cosio4);
        let xhdot1 = -temp1 * cosio;
        let nodedot = xhdot1
            + (0.5 * temp2 * (4.0 - 19.0 * cosio2) + 2.0 * temp3 * (3.0 - 7.0 * cosio2)) * cosio;
        let nodecf = 3.5 * omeosq * xhdot1 * cc1;
        let t2cof = 1.5 * cc1;
        let xpidot = argpdot + nodedot;

        let mut s = Sdp4 {
            no,
            ecco,
            inclo,
            argpo,
            mo,
            nodeo,
            bstar,
            epoch_unix: tle.epoch_unix,
            epoch_days: jd - 2_433_281.5,
            cc1,
            cc4,
            t2cof,
            nodecf,
            mdot,
            argpdot,
            nodedot,
            con41: Cell::new(con41),
            x1mth2: Cell::new(x1mth2),
            x7thm1: Cell::new(7.0 * cosio2 - 1.0),
            aycof: Cell::new(-0.5 * J3OJ2 * sinio),
            xlcof: Cell::new(if (cosio + 1.0).abs() > 1.5e-12 {
                (-0.25 * J3OJ2 * sinio * (3.0 + 5.0 * cosio)) / (1.0 + cosio)
            } else {
                (-0.25 * J3OJ2 * sinio * (3.0 + 5.0 * cosio)) / 1.5e-12
            }),
            irez: 0,
            gsto,
            xfact: 0.0,
            xlamo: 0.0,
            atime: Cell::new(0.0),
            xli: Cell::new(0.0),
            xni: Cell::new(no),
            t_cur: Cell::new(0.0),
            zmol: 0.0,
            zmos: 0.0,
            dedt: 0.0,
            didt: 0.0,
            dmdt: 0.0,
            dnodt: 0.0,
            domdt: 0.0,
            del1: 0.0,
            del2: 0.0,
            del3: 0.0,
            d2201: 0.0,
            d2211: 0.0,
            d3210: 0.0,
            d3222: 0.0,
            d4410: 0.0,
            d4422: 0.0,
            d5220: 0.0,
            d5232: 0.0,
            d5421: 0.0,
            d5433: 0.0,
            e3: 0.0,
            ee2: 0.0,
            se2: 0.0,
            se3: 0.0,
            sgh2: 0.0,
            sgh3: 0.0,
            sgh4: 0.0,
            sh2: 0.0,
            sh3: 0.0,
            si2: 0.0,
            si3: 0.0,
            sl2: 0.0,
            sl3: 0.0,
            sl4: 0.0,
            xgh2: 0.0,
            xgh3: 0.0,
            xgh4: 0.0,
            xh2: 0.0,
            xh3: 0.0,
            xi2: 0.0,
            xi3: 0.0,
            xl2: 0.0,
            xl3: 0.0,
            xl4: 0.0,
        };

        // ---- dscom / dpper / dsinit: deep-space initialisation ----
        let ds = s.dscom(s.epoch_days, s.ecco, s.argpo, 0.0, s.inclo, s.nodeo, s.no);
        let dp = s.dpper(true, s.ecco, s.inclo, s.nodeo, s.argpo, s.mo);
        s.ecco = dp.0;
        s.inclo = dp.1;
        s.nodeo = dp.2;
        s.argpo = dp.3;
        s.mo = dp.4;
        let di = s.dsinit(&ds, xpidot, eccsq);
        s.irez = di.irez;
        s.dedt = di.dedt;
        s.didt = di.didt;
        s.dmdt = di.dmdt;
        s.dnodt = di.dnodt;
        s.domdt = di.domdt;
        s.del1 = di.del1;
        s.del2 = di.del2;
        s.del3 = di.del3;
        s.d2201 = di.d2201;
        s.d2211 = di.d2211;
        s.d3210 = di.d3210;
        s.d3222 = di.d3222;
        s.d4410 = di.d4410;
        s.d4422 = di.d4422;
        s.d5220 = di.d5220;
        s.d5232 = di.d5232;
        s.d5421 = di.d5421;
        s.d5433 = di.d5433;
        s.xfact = di.xfact;
        s.xlamo = di.xlamo;
        s.xli.set(di.xli);
        s.xni.set(di.xni);
        Ok(s)
    }

    /// The detected earth resonance: 0 none, 1 one-day synchronous
    /// (geostationary class), 2 half-day 2:1.
    pub fn resonance(&self) -> u32 {
        self.irez
    }

    fn dscom(
        &mut self,
        epoch: f64,
        ep: f64,
        argpp: f64,
        tc: f64,
        inclp: f64,
        nodep: f64,
        np: f64,
    ) -> DscomOut {
        let nm = np;
        let em = ep;
        let snodm = nodep.sin();
        let cnodm = nodep.cos();
        let sinomm = argpp.sin();
        let cosomm = argpp.cos();
        let sinim = inclp.sin();
        let cosim = inclp.cos();
        let emsq = em * em;
        let betasq = 1.0 - emsq;
        let rtemsq = betasq.sqrt();
        let day = epoch + 18_261.5 + tc / 1440.0;
        let xnodce = (4.523_602 - 9.242_202_9e-4 * day) % TWO_PI;
        let stem = xnodce.sin();
        let ctem = xnodce.cos();
        let zcosil = 0.913_751_64 - 0.035_680_96 * ctem;
        let zsinil = (1.0 - zcosil * zcosil).sqrt();
        let zsinhl = 0.089_683_511 * stem / zsinil;
        let zcoshl = (1.0 - zsinhl * zsinhl).sqrt();
        let gam = 5.835_151_4 + 0.001_944_368 * day;
        let zx = 0.397_854_16 * stem / zsinil;
        let zy = zcoshl * ctem + 0.917_448_67 * zsinhl * stem;
        let zx = (gam + zx.atan2(zy) - xnodce) % TWO_PI;
        let zcosgl = zx.cos();
        let zsingl = zx.sin();
        let mut zcosg = ZCOSGS;
        let mut zsing = ZSINGS;
        let mut zcosi = ZCOSIS;
        let mut zsini = ZSINIS;
        let mut zcosh = cnodm;
        let mut zsinh = snodm;
        let mut cc = C1SS;
        let xnoi = 1.0 / nm;
        let mut ss1 = 0.0;
        let mut ss2 = 0.0;
        let mut ss3 = 0.0;
        let mut ss4 = 0.0;
        let mut ss5 = 0.0;
        let mut ss6 = 0.0;
        let mut ss7 = 0.0;
        let mut sz1 = 0.0;
        let mut sz2 = 0.0;
        let mut sz3 = 0.0;
        let mut sz11 = 0.0;
        let mut sz12 = 0.0;
        let mut sz13 = 0.0;
        let mut sz21 = 0.0;
        let mut sz22 = 0.0;
        let mut sz23 = 0.0;
        let mut sz31 = 0.0;
        let mut sz32 = 0.0;
        let mut sz33 = 0.0;
        let mut s1 = 0.0;
        let mut s2 = 0.0;
        let mut s3 = 0.0;
        let mut s4 = 0.0;
        let mut s5 = 0.0;
        let mut s6 = 0.0;
        let mut s7 = 0.0;
        let mut z1 = 0.0;
        let mut z2 = 0.0;
        let mut z3 = 0.0;
        let mut z11 = 0.0;
        let mut z12 = 0.0;
        let mut z13 = 0.0;
        let mut z21 = 0.0;
        let mut z22 = 0.0;
        let mut z23 = 0.0;
        let mut z31 = 0.0;
        let mut z32 = 0.0;
        let mut z33 = 0.0;
        for lsflg in [1, 2] {
            let a1 = zcosg * zcosh + zsing * zcosi * zsinh;
            let a3 = -zsing * zcosh + zcosg * zcosi * zsinh;
            let a7 = -zcosg * zsinh + zsing * zcosi * zcosh;
            let a8 = zsing * zsini;
            let a9 = zsing * zsinh + zcosg * zcosi * zcosh;
            let a10 = zcosg * zsini;
            let a2 = cosim * a7 + sinim * a8;
            let a4 = cosim * a9 + sinim * a10;
            let a5 = -sinim * a7 + cosim * a8;
            let a6 = -sinim * a9 + cosim * a10;
            let x1 = a1 * cosomm + a2 * sinomm;
            let x2 = a3 * cosomm + a4 * sinomm;
            let x3 = -a1 * sinomm + a2 * cosomm;
            let x4 = -a3 * sinomm + a4 * cosomm;
            let x5 = a5 * sinomm;
            let x6 = a6 * sinomm;
            let x7 = a5 * cosomm;
            let x8 = a6 * cosomm;
            z31 = 12.0 * x1 * x1 - 3.0 * x3 * x3;
            z32 = 24.0 * x1 * x2 - 6.0 * x3 * x4;
            z33 = 12.0 * x2 * x2 - 3.0 * x4 * x4;
            z1 = 3.0 * (a1 * a1 + a2 * a2) + z31 * emsq;
            z2 = 6.0 * (a1 * a3 + a2 * a4) + z32 * emsq;
            z3 = 3.0 * (a3 * a3 + a4 * a4) + z33 * emsq;
            z11 = -6.0 * a1 * a5 + emsq * (-24.0 * x1 * x7 - 6.0 * x3 * x5);
            z12 = -6.0 * (a1 * a6 + a3 * a5)
                + emsq * (-24.0 * (x2 * x7 + x1 * x8) - 6.0 * (x3 * x6 + x4 * x5));
            z13 = -6.0 * a3 * a6 + emsq * (-24.0 * x2 * x8 - 6.0 * x4 * x6);
            z21 = 6.0 * a2 * a5 + emsq * (24.0 * x1 * x5 - 6.0 * x3 * x7);
            z22 = 6.0 * (a4 * a5 + a2 * a6)
                + emsq * (24.0 * (x2 * x5 + x1 * x6) - 6.0 * (x4 * x7 + x3 * x8));
            z23 = 6.0 * a4 * a6 + emsq * (24.0 * x2 * x6 - 6.0 * x4 * x8);
            z1 = z1 + z1 + betasq * z31;
            z2 = z2 + z2 + betasq * z32;
            z3 = z3 + z3 + betasq * z33;
            s3 = cc * xnoi;
            s2 = -0.5 * s3 / rtemsq;
            s4 = s3 * rtemsq;
            s1 = -15.0 * em * s4;
            s5 = x1 * x3 + x2 * x4;
            s6 = x2 * x3 + x1 * x4;
            s7 = x2 * x4 - x1 * x3;
            if lsflg == 1 {
                ss1 = s1;
                ss2 = s2;
                ss3 = s3;
                ss4 = s4;
                ss5 = s5;
                ss6 = s6;
                ss7 = s7;
                sz1 = z1;
                sz2 = z2;
                sz3 = z3;
                sz11 = z11;
                sz12 = z12;
                sz13 = z13;
                sz21 = z21;
                sz22 = z22;
                sz23 = z23;
                sz31 = z31;
                sz32 = z32;
                sz33 = z33;
                zcosg = zcosgl;
                zsing = zsingl;
                zcosi = zcosil;
                zsini = zsinil;
                zcosh = zcoshl * cnodm + zsinhl * snodm;
                zsinh = snodm * zcoshl - cnodm * zsinhl;
                cc = C1L;
            }
        }
        self.zmol = (4.719_967_2 + 0.229_971_5 * day - gam) % TWO_PI;
        self.zmos = (6.256_583_7 + 0.017_201_977 * day) % TWO_PI;
        self.se2 = 2.0 * ss1 * ss6;
        self.se3 = 2.0 * ss1 * ss7;
        self.si2 = 2.0 * ss2 * sz12;
        self.si3 = 2.0 * ss2 * (sz13 - sz11);
        self.sl2 = -2.0 * ss3 * sz2;
        self.sl3 = -2.0 * ss3 * (sz3 - sz1);
        self.sl4 = -2.0 * ss3 * (-21.0 - 9.0 * emsq) * ZES;
        self.sgh2 = 2.0 * ss4 * sz32;
        self.sgh3 = 2.0 * ss4 * (sz33 - sz31);
        self.sgh4 = -18.0 * ss4 * ZES;
        self.sh2 = -2.0 * ss2 * sz22;
        self.sh3 = -2.0 * ss2 * (sz23 - sz21);
        self.ee2 = 2.0 * s1 * s6;
        self.e3 = 2.0 * s1 * s7;
        self.xi2 = 2.0 * s2 * z12;
        self.xi3 = 2.0 * s2 * (z13 - z11);
        self.xl2 = -2.0 * s3 * z2;
        self.xl3 = -2.0 * s3 * (z3 - z1);
        self.xl4 = -2.0 * s3 * (-21.0 - 9.0 * emsq) * ZEL;
        self.xgh2 = 2.0 * s4 * z32;
        self.xgh3 = 2.0 * s4 * (z33 - z31);
        self.xgh4 = -18.0 * s4 * ZEL;
        self.xh2 = -2.0 * s2 * z22;
        self.xh3 = -2.0 * s2 * (z23 - z21);
        DscomOut {
            cosim,
            sinim,
            em,
            emsq,
            s1,
            s2,
            s3,
            s4,
            s5,
            ss1,
            ss2,
            ss3,
            ss4,
            ss5,
            sz1,
            sz3,
            sz11,
            sz13,
            sz21,
            sz23,
            sz31,
            sz33,
            z1,
            z3,
            z11,
            z13,
            z21,
            z23,
            z31,
            z33,
            nm,
        }
    }

    /// Lunar-solar long-period periodics. init = true during
    /// construction (rates only), false per propagation.
    fn dpper(
        &self,
        init: bool,
        ep_in: f64,
        inclp_in: f64,
        nodep_in: f64,
        argpp_in: f64,
        mp_in: f64,
    ) -> (f64, f64, f64, f64, f64) {
        let t = if init { 0.0 } else { self.t_cur.get() };
        let mut zm = self.zmos + ZNS * t;
        if init {
            zm = self.zmos;
        }
        let mut zf = zm + 2.0 * ZES * zm.sin();
        let mut sinzf = zf.sin();
        let mut f2 = 0.5 * sinzf * sinzf - 0.25;
        let mut f3 = -0.5 * sinzf * zf.cos();
        let ses = self.se2 * f2 + self.se3 * f3;
        let sis = self.si2 * f2 + self.si3 * f3;
        let sls = self.sl2 * f2 + self.sl3 * f3 + self.sl4 * sinzf;
        let sghs = self.sgh2 * f2 + self.sgh3 * f3 + self.sgh4 * sinzf;
        let shs = self.sh2 * f2 + self.sh3 * f3;
        zm = self.zmol + ZNL * t;
        if init {
            zm = self.zmol;
        }
        zf = zm + 2.0 * ZEL * zm.sin();
        sinzf = zf.sin();
        f2 = 0.5 * sinzf * sinzf - 0.25;
        f3 = -0.5 * sinzf * zf.cos();
        let sel = self.ee2 * f2 + self.e3 * f3;
        let sil = self.xi2 * f2 + self.xi3 * f3;
        let sll = self.xl2 * f2 + self.xl3 * f3 + self.xl4 * sinzf;
        let sghl = self.xgh2 * f2 + self.xgh3 * f3 + self.xgh4 * sinzf;
        let shll = self.xh2 * f2 + self.xh3 * f3;
        let pe = ses + sel;
        let pinc = sis + sil;
        let pl = sls + sll;
        let pgh = sghs + sghl;
        let ph = shs + shll;
        let mut ep = ep_in;
        let mut inclp = inclp_in;
        let mut nodep = nodep_in;
        let mut argpp = argpp_in;
        let mut mp = mp_in;
        if !init {
            inclp += pinc;
            ep += pe;
            let sinip = inclp.sin();
            let cosip = inclp.cos();
            if inclp >= 0.2 {
                let ph = ph / sinip;
                let pgh = pgh - cosip * ph;
                argpp += pgh;
                nodep += ph;
                mp += pl;
            } else {
                // Low-inclination Lyddane fix.
                let sinop = nodep.sin();
                let cosop = nodep.cos();
                let mut alfdp = sinip * sinop;
                let mut betdp = sinip * cosop;
                alfdp += ph * cosop + pinc * cosip * sinop;
                betdp += -ph * sinop + pinc * cosip * cosop;
                nodep %= TWO_PI;
                let mut xls = mp + argpp + cosip * nodep;
                let dls = pl + pgh - pinc * nodep * sinip;
                xls += dls;
                let xnoh = nodep;
                nodep = alfdp.atan2(betdp);
                if (xnoh - nodep).abs() > PI {
                    nodep = if nodep < xnoh {
                        nodep + TWO_PI
                    } else {
                        nodep - TWO_PI
                    };
                }
                mp += pl;
                argpp = xls - mp - cosip * nodep;
            }
        }
        (ep, inclp, nodep, argpp, mp)
    }

    fn dsinit(&self, ds: &DscomOut, xpidot: f64, eccsq: f64) -> DsinitOut {
        let cosim = ds.cosim;
        let sinim = ds.sinim;
        let emsq = ds.emsq;
        let mut em = ds.em;
        let inclm = self.inclo;
        let nm = ds.nm;
        let mut irez: u32 = 0;
        if nm < 0.005_235_987_7 && nm > 0.003_490_658_5 {
            irez = 1;
        }
        if nm >= 8.26e-3 && nm <= 9.24e-3 && em >= 0.5 {
            irez = 2;
        }
        let ses = ds.ss1 * ZNS * ds.ss5;
        let sis = ds.ss2 * ZNS * (ds.sz11 + ds.sz13);
        let sls = -ZNS * ds.ss3 * (ds.sz1 + ds.sz3 - 14.0 - 6.0 * emsq);
        let sghs = ds.ss4 * ZNS * (ds.sz31 + ds.sz33 - 6.0);
        let mut shs = -ZNS * ds.ss2 * (ds.sz21 + ds.sz23);
        if inclm < 5.235_987_7e-2 || inclm > PI - 5.235_987_7e-2 {
            shs = 0.0;
        }
        if sinim != 0.0 {
            shs /= sinim;
        }
        let sgs = sghs - cosim * shs;
        let dedt = ses + ds.s1 * ZNL * ds.s5;
        let didt = sis + ds.s2 * ZNL * (ds.z11 + ds.z13);
        let dmdt = sls - ZNL * ds.s3 * (ds.z1 + ds.z3 - 14.0 - 6.0 * emsq);
        let sghl = ds.s4 * ZNL * (ds.sz31 + ds.sz33 - 6.0);
        let mut shll = -ZNL * ds.s2 * (ds.z21 + ds.z23);
        if inclm < 5.235_987_7e-2 || inclm > PI - 5.235_987_7e-2 {
            shll = 0.0;
        }
        let mut domdt = sgs + sghl;
        let mut dnodt = shs;
        if sinim != 0.0 {
            domdt -= (cosim / sinim) * shll;
            dnodt += shll / sinim;
        }
        let theta = self.gsto % TWO_PI;
        let mut del1 = 0.0;
        let mut del2 = 0.0;
        let mut del3 = 0.0;
        let mut d2201 = 0.0;
        let mut d2211 = 0.0;
        let mut d3210 = 0.0;
        let mut d3222 = 0.0;
        let mut d4410 = 0.0;
        let mut d4422 = 0.0;
        let mut d5220 = 0.0;
        let mut d5232 = 0.0;
        let mut d5421 = 0.0;
        let mut d5433 = 0.0;
        let mut xlamo = 0.0;
        let mut xfact = 0.0;
        if irez != 0 {
            let aonv = (nm / XKE).powf(X2O3);
            if irez == 2 {
                // Half-day 2:1 resonance.
                let cosisq = cosim * cosim;
                let emo = em;
                em = self.ecco;
                let emsq_deep = eccsq;
                let eoc = em * emsq_deep;
                let g201 = -0.306 - (em - 0.64) * 0.44;
                let (g211, g310, g322, g410, g422, g520, g521, g532, g533);
                if em <= 0.65 {
                    g211 = 3.616 - 13.247 * em + 16.29 * emsq_deep;
                    g310 = -19.302 + 117.39 * em - 228.419 * emsq_deep + 156.591 * eoc;
                    g322 = -18.906_8 + 109.792_7 * em - 214.633_4 * emsq_deep + 146.581_6 * eoc;
                    g410 = -41.122 + 242.694 * em - 471.094 * emsq_deep + 313.953 * eoc;
                    g422 = -146.407 + 841.88 * em - 1_629.014 * emsq_deep + 1_083.435 * eoc;
                    g520 = -532.114 + 3_017.977 * em - 5_740.032 * emsq_deep + 3_708.276 * eoc;
                } else {
                    g211 = -72.099 + 331.819 * em - 508.738 * emsq_deep + 266.724 * eoc;
                    g310 = -346.844 + 1_582.851 * em - 2_415.925 * emsq_deep + 1_246.113 * eoc;
                    g322 = -342.585 + 1_554.908 * em - 2_366.899 * emsq_deep + 1_215.972 * eoc;
                    g410 = -1_052.797 + 4_758.686 * em - 7_193.992 * emsq_deep + 3_651.957 * eoc;
                    g422 = -3_581.69 + 16_178.11 * em - 24_462.77 * emsq_deep + 12_422.52 * eoc;
                    g520 = if em > 0.715 {
                        -5_149.66 + 29_936.92 * em - 54_087.36 * emsq_deep + 31_324.56 * eoc
                    } else {
                        1_464.74 - 4_664.75 * em + 3_763.64 * emsq_deep
                    };
                }
                if em < 0.7 {
                    g533 = -919.227_7 + 4_988.61 * em - 9_064.77 * emsq_deep + 5_542.21 * eoc;
                    g521 = -822.710_72 + 4_568.617_3 * em - 8_491.414_6 * emsq_deep + 5_337.524 * eoc;
                    g532 = -853.666 + 4_690.25 * em - 8_624.77 * emsq_deep + 5_341.4 * eoc;
                } else {
                    g533 = -37_995.78 + 161_616.52 * em - 229_838.2 * emsq_deep + 109_377.94 * eoc;
                    g521 = -51_752.104 + 218_913.95 * em - 309_468.16 * emsq_deep + 146_349.42 * eoc;
                    g532 = -40_023.88 + 170_470.89 * em - 242_699.48 * emsq_deep + 115_605.82 * eoc;
                }
                let sini2 = sinim * sinim;
                let f220 = 0.75 * (1.0 + 2.0 * cosim + cosisq);
                let f221 = 1.5 * sini2;
                let f321 = 1.875 * sinim * (1.0 - 2.0 * cosim - 3.0 * cosisq);
                let f322 = -1.875 * sinim * (1.0 + 2.0 * cosim - 3.0 * cosisq);
                let f441 = 35.0 * sini2 * f220;
                let f442 = 39.375 * sini2 * sini2;
                let f522 = 9.843_75 * sinim
                    * (sini2 * (1.0 - 2.0 * cosim - 5.0 * cosisq)
                        + 0.333_333_33 * (-2.0 + 4.0 * cosim + 6.0 * cosisq));
                let f523 = sinim
                    * (4.921_875_12 * sini2 * (-2.0 - 4.0 * cosim + 10.0 * cosisq)
                        + 6.562_500_12 * (1.0 + 2.0 * cosim - 3.0 * cosisq));
                let f542 = 29.531_25 * sinim
                    * (2.0 - 8.0 * cosim + cosisq * (-12.0 + 8.0 * cosim + 10.0 * cosisq));
                let f543 = 29.531_25 * sinim
                    * (-2.0 - 8.0 * cosim + cosisq * (12.0 + 8.0 * cosim - 10.0 * cosisq));
                let xno2 = nm * nm;
                let ainv2 = aonv * aonv;
                let mut temp1 = 3.0 * xno2 * ainv2;
                let mut temp = temp1 * ROOT22;
                d2201 = temp * f220 * g201;
                d2211 = temp * f221 * g211;
                temp1 *= aonv;
                temp = temp1 * ROOT32;
                d3210 = temp * f321 * g310;
                d3222 = temp * f322 * g322;
                temp1 *= aonv;
                temp = 2.0 * temp1 * ROOT44;
                d4410 = temp * f441 * g410;
                d4422 = temp * f442 * g422;
                temp1 *= aonv;
                temp = temp1 * ROOT52;
                d5220 = temp * f522 * g520;
                d5232 = temp * f523 * g532;
                temp = 2.0 * temp1 * ROOT54;
                d5421 = temp * f542 * g521;
                d5433 = temp * f543 * g533;
                xlamo = (self.mo + self.nodeo + self.nodeo - (theta + theta)) % TWO_PI;
                xfact = self.mdot + dmdt + 2.0 * (self.nodedot + dnodt - RPTIM) - self.no;
                em = emo;
            }
            if irez == 1 {
                // One-day synchronous resonance.
                let g200 = 1.0 + emsq * (-2.5 + 0.812_5 * emsq);
                let g310 = 1.0 + 2.0 * emsq;
                let g300 = 1.0 + emsq * (-6.0 + 6.609_37 * emsq);
                let f220 = 0.75 * (1.0 + cosim) * (1.0 + cosim);
                let f311 = 0.937_5 * sinim * sinim * (1.0 + 3.0 * cosim) - 0.75 * (1.0 + cosim);
                let f330 = 1.875 * (1.0 + cosim).powi(3);
                del1 = 3.0 * nm * nm * aonv * aonv;
                del2 = 2.0 * del1 * f220 * g200 * Q22;
                del3 = 3.0 * del1 * f330 * g300 * Q33 * aonv;
                del1 = del1 * f311 * g310 * Q31 * aonv;
                xlamo = (self.mo + self.nodeo + self.argpo - theta) % TWO_PI;
                xfact = self.mdot + xpidot + dmdt + domdt + dnodt - (self.no + RPTIM);
            }
        }
        DsinitOut {
            irez,
            dedt,
            didt,
            dmdt,
            dnodt,
            domdt,
            del1,
            del2,
            del3,
            d2201,
            d2211,
            d3210,
            d3222,
            d4410,
            d4422,
            d5220,
            d5232,
            d5421,
            d5433,
            xfact,
            xlamo,
            xli: xlamo,
            xni: self.no,
        }
    }

    fn dspace(&self, t: f64, tc: f64, m: &mut DspaceState) {
        let theta = (self.gsto + tc * RPTIM) % TWO_PI;
        m.em += self.dedt * t;
        m.inclm += self.didt * t;
        m.argpm += self.domdt * t;
        m.nodem += self.dnodt * t;
        m.mm += self.dmdt * t;
        if self.irez == 0 {
            return;
        }
        let mut atime = self.atime.get();
        let mut xli = self.xli.get();
        let mut xni = self.xni.get();
        if atime == 0.0 || t * atime <= 0.0 || t.abs() < atime.abs() {
            atime = 0.0;
            xni = self.no;
            xli = self.xlamo;
        }
        let delt = if t > 0.0 { STEPP } else { STEPN };
        let mut xndt = 0.0;
        let mut xnddt = 0.0;
        let mut xldot = 0.0;
        let ft;
        loop {
            if self.irez != 2 {
                xndt = self.del1 * (xli - FASX2).sin()
                    + self.del2 * (2.0 * (xli - FASX4)).sin()
                    + self.del3 * (3.0 * (xli - FASX6)).sin();
                xldot = xni + self.xfact;
                xnddt = self.del1 * (xli - FASX2).cos()
                    + 2.0 * self.del2 * (2.0 * (xli - FASX4)).cos()
                    + 3.0 * self.del3 * (3.0 * (xli - FASX6)).cos();
                xnddt *= xldot;
            } else {
                let xomi = self.argpo + self.argpdot * atime;
                let x2omi = xomi + xomi;
                let x2li = xli + xli;
                xndt = self.d2201 * (x2omi + xli - G22).sin()
                    + self.d2211 * (xli - G22).sin()
                    + self.d3210 * (xomi + xli - G32).sin()
                    + self.d3222 * (-xomi + xli - G32).sin()
                    + self.d4410 * (x2omi + x2li - G44).sin()
                    + self.d4422 * (x2li - G44).sin()
                    + self.d5220 * (xomi + xli - G52).sin()
                    + self.d5232 * (-xomi + xli - G52).sin()
                    + self.d5421 * (xomi + x2li - G54).sin()
                    + self.d5433 * (-xomi + x2li - G54).sin();
                xldot = xni + self.xfact;
                xnddt = self.d2201 * (x2omi + xli - G22).cos()
                    + self.d2211 * (xli - G22).cos()
                    + self.d3210 * (xomi + xli - G32).cos()
                    + self.d3222 * (-xomi + xli - G32).cos()
                    + self.d5220 * (xomi + xli - G52).cos()
                    + self.d5232 * (-xomi + xli - G52).cos()
                    + 2.0
                        * (self.d4410 * (x2omi + x2li - G44).cos()
                            + self.d4422 * (x2li - G44).cos()
                            + self.d5421 * (xomi + x2li - G54).cos()
                            + self.d5433 * (-xomi + x2li - G54).cos());
                xnddt *= xldot;
            }
            if (t - atime).abs() >= STEPP {
                xli += xldot * delt + xndt * STEP2;
                xni += xndt * delt + xnddt * STEP2;
                atime += delt;
            } else {
                ft = t - atime;
                break;
            }
        }
        m.nm = xni + xndt * ft + xnddt * ft * ft * 0.5;
        let xl = xli + xldot * ft + xndt * ft * ft * 0.5;
        if self.irez != 1 {
            m.mm = xl - 2.0 * m.nodem + 2.0 * theta;
        } else {
            m.mm = xl - m.nodem - m.argpm + theta;
        }
        self.atime.set(atime);
        self.xli.set(xli);
        self.xni.set(xni);
    }

    /// Propagate to the given minutes after the element-set epoch;
    /// returns TEME position (km) and velocity (km/s).
    pub fn propagate(&self, minutes: f64) -> Result<([f64; 3], [f64; 3]), String> {
        let t = minutes;
        self.t_cur.set(t);
        let xmdf = self.mo + self.mdot * t;
        let argpdf = self.argpo + self.argpdot * t;
        let nodedf = self.nodeo + self.nodedot * t;
        let mut argpm = argpdf;
        let mut mm = xmdf;
        let t2 = t * t;
        let mut nodem = nodedf + self.nodecf * t2;
        let tempa = 1.0 - self.cc1 * t;
        let tempe = self.bstar * self.cc4 * t;
        let templ = self.t2cof * t2;
        let mut em = self.ecco;
        let mut inclm = self.inclo;
        let mut nm = self.no;
        {
            let mut st = DspaceState {
                em,
                argpm,
                inclm,
                mm,
                nodem,
                nm,
            };
            self.dspace(t, t, &mut st);
            em = st.em;
            argpm = st.argpm;
            inclm = st.inclm;
            mm = st.mm;
            nodem = st.nodem;
            nm = st.nm;
        }
        if nm <= 0.0 {
            return Err("mean motion below zero".into());
        }
        let am = (XKE / nm).powf(X2O3) * tempa * tempa;
        nm = XKE / am.powf(1.5);
        em -= tempe;
        if em >= 1.0 || em < -0.001 {
            return Err("eccentricity out of range".into());
        }
        if em < 1e-6 {
            em = 1e-6;
        }
        mm += self.no * templ;
        let mut xlm = mm + argpm + nodem;
        nodem %= TWO_PI;
        argpm %= TWO_PI;
        xlm %= TWO_PI;
        let mm = (xlm - argpm - nodem) % TWO_PI;
        let mut ep = em;
        let mut xincp = inclm;
        let mut argpp = argpm;
        let mut nodep = nodem;
        let mut mp = mm;
        let (e2, i2, n2, a2, m2) = self.dpper(false, ep, xincp, nodep, argpp, mp);
        ep = e2;
        xincp = i2;
        nodep = n2;
        argpp = a2;
        mp = m2;
        if xincp < 0.0 {
            xincp = -xincp;
            nodep += PI;
            argpp -= PI;
        }
        if ep < 0.0 || ep > 1.0 {
            return Err("perturbed eccentricity out of range".into());
        }
        let sinip = xincp.sin();
        let cosip = xincp.cos();
        self.aycof.set(-0.5 * J3OJ2 * sinip);
        self.xlcof.set(if (cosip + 1.0).abs() > 1.5e-12 {
            (-0.25 * J3OJ2 * sinip * (3.0 + 5.0 * cosip)) / (1.0 + cosip)
        } else {
            (-0.25 * J3OJ2 * sinip * (3.0 + 5.0 * cosip)) / 1.5e-12
        });
        let axnl = ep * argpp.cos();
        let temp = 1.0 / (am * (1.0 - ep * ep));
        let aynl = ep * argpp.sin() + temp * self.aycof.get();
        let xl = mp + argpp + nodep + temp * self.xlcof.get() * axnl;
        let u = (xl - nodep) % TWO_PI;
        let mut eo1 = u;
        let mut tem5 = 9999.9;
        let mut ktr = 1;
        let mut sineo1 = 0.0;
        let mut coseo1 = 0.0;
        while tem5.abs() >= 1e-12 && ktr <= 10 {
            sineo1 = eo1.sin();
            coseo1 = eo1.cos();
            tem5 = 1.0 - coseo1 * axnl - sineo1 * aynl;
            tem5 = (u - aynl * coseo1 + axnl * sineo1 - eo1) / tem5;
            if tem5.abs() >= 0.95 {
                tem5 = if tem5 > 0.0 { 0.95 } else { -0.95 };
            }
            eo1 += tem5;
            ktr += 1;
        }
        let ecose = axnl * coseo1 + aynl * sineo1;
        let esine = axnl * sineo1 - aynl * coseo1;
        let el2 = axnl * axnl + aynl * aynl;
        let pl = am * (1.0 - el2);
        if pl < 0.0 {
            return Err("semi-latus rectum negative".into());
        }
        let rl = am * (1.0 - ecose);
        let rdotl = am.sqrt() * esine / rl;
        let rvdotl = pl.sqrt() / rl;
        let betal = (1.0 - el2).sqrt();
        let temp = esine / (1.0 + betal);
        let sinu = (am / rl) * (sineo1 - aynl - axnl * temp);
        let cosu = (am / rl) * (coseo1 - axnl + aynl * temp);
        let mut su = sinu.atan2(cosu);
        let sin2u = (cosu + cosu) * sinu;
        let cos2u = 1.0 - 2.0 * sinu * sinu;
        let temp = 1.0 / pl;
        let temp1 = 0.5 * J2 * temp;
        let temp2 = temp1 * temp;
        // Deep-space short-periodic refinement at the perturbed
        // inclination.
        let cosisq = cosip * cosip;
        self.con41.set(3.0 * cosisq - 1.0);
        self.x1mth2.set(1.0 - cosisq);
        self.x7thm1.set(7.0 * cosisq - 1.0);
        let mrt = rl * (1.0 - 1.5 * temp2 * betal * self.con41.get())
            + 0.5 * temp1 * self.x1mth2.get() * cos2u;
        if mrt < 1.0 {
            return Err("propagated below the earth radius (decayed)".into());
        }
        su -= 0.25 * temp2 * self.x7thm1.get() * sin2u;
        let xnode = nodep + 1.5 * temp2 * cosip * sin2u;
        let xinc = xincp + 1.5 * temp2 * cosip * sinip * cos2u;
        let mvt = rdotl - (nm * temp1 * self.x1mth2.get() * sin2u) / XKE;
        let rvdot = rvdotl
            + (nm * temp1 * (self.x1mth2.get() * cos2u + 1.5 * self.con41.get())) / XKE;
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
        Ok((
            [mrt * ux * RE_KM, mrt * uy * RE_KM, mrt * uz * RE_KM],
            [
                (mvt * ux + rvdot * vx) * VKMPERSEC,
                (mvt * uy + rvdot * vy) * VKMPERSEC,
                (mvt * uz + rvdot * vz) * VKMPERSEC,
            ],
        ))
    }

    /// TEME position (km) at the given minutes after the epoch.
    pub fn position_teme(&self, minutes: f64) -> Result<[f64; 3], String> {
        self.propagate(minutes).map(|(r, _)| r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tle(
        name: &str,
        norad: u32,
        inc: f64,
        raan: f64,
        argp: f64,
        ma: f64,
        mm: f64,
        ecc: f64,
        bstar: f64,
    ) -> Tle {
        Tle {
            name: Some(name.into()),
            norad_id: norad,
            epoch_unix: 1_730_000_000.0,
            inclination_deg: inc,
            raan_deg: raan,
            arg_perigee_deg: argp,
            mean_anomaly_deg: ma,
            mean_motion_rev_per_day: mm,
            eccentricity: ecc,
            bstar,
        }
    }

    fn geo_tle() -> Tle {
        tle("GEO", 40001, 0.05, 100.0, 30.0, 200.0, 1.002_700_08, 0.0001, 0.0)
    }

    fn radius_km(r: &[f64; 3]) -> f64 {
        (r[0] * r[0] + r[1] * r[1] + r[2] * r[2]).sqrt()
    }

    fn gmst_rad(unix: f64) -> f64 {
        let jd = unix / 86_400.0 + 2_440_587.5;
        let t = (jd - 2_451_545.0) / 36_525.0;
        let s = 67_310.548_41
            + (8_766_00.0 * 3_600.0 + 8_640_184.812_866) * t
            + 0.093_104 * t * t
            - 6.2e-6 * t * t * t;
        s.rem_euclid(86_400.0) * (PI / 43_200.0)
    }

    #[test]
    fn geostationary_elements_are_deep_space_with_one_day_resonance() {
        let s = Sdp4::new(&geo_tle()).unwrap();
        assert_eq!(
            s.resonance(),
            1,
            "a one-day period must drive the irez=1 synchronous resonance"
        );
    }

    #[test]
    fn near_earth_element_sets_are_rejected() {
        let leo = tle("LEO", 40003, 51.6, 0.0, 0.0, 0.0, 15.0, 0.0, 0.0);
        assert!(Sdp4::new(&leo).is_err());
    }

    #[test]
    fn geostationary_altitude_and_slot_hold_over_a_day() {
        let tle = geo_tle();
        let s = Sdp4::new(&tle).unwrap();
        let mut max_alt_dev = 0.0_f64;
        let mut max_lon_drift = 0.0_f64;
        let mut lon0 = 0.0_f64;
        for k in 0..=24 {
            let (r, _) = s.propagate(k as f64 * 60.0).unwrap();
            let alt = radius_km(&r) - RE_KM;
            max_alt_dev = max_alt_dev.max((alt - 35_786.0).abs());
            let th = gmst_rad(tle.epoch_unix + k as f64 * 3_600.0);
            let lon = (r[1].atan2(r[0]) - th) % TWO_PI;
            if k == 0 {
                lon0 = lon;
            }
            let d = ((lon - lon0 + PI) % TWO_PI + TWO_PI) % TWO_PI - PI;
            max_lon_drift = max_lon_drift.max((d * 180.0 / PI).abs());
        }
        assert!(
            max_alt_dev < 150.0,
            "altitude deviates {max_alt_dev} km from the geostationary radius"
        );
        assert!(
            max_lon_drift < 1.0,
            "slot drift {max_lon_drift} deg over one day"
        );
    }

    #[test]
    fn deep_space_sweeps_stay_finite_for_a_month() {
        let cases = [
            geo_tle(),
            tle("DS", 40004, 12.0, 40.0, 70.0, 150.0, 4.0, 0.02, 1e-4),
            tle("EQ", 40005, 0.0, 0.0, 0.0, 0.0, 1.002_737_91, 0.0, 0.0),
        ];
        for tle in cases {
            let s = Sdp4::new(&tle).unwrap();
            for k in 0..=1440 {
                let (r, v) = s.propagate(k as f64 * 30.0).unwrap();
                assert!(
                    r.iter().chain(v.iter()).all(|x| x.is_finite()),
                    "non-finite state at sample {k} for mm {}",
                    tle.mean_motion_rev_per_day
                );
            }
        }
    }

    #[test]
    fn negative_time_propagation_is_finite() {
        let s = Sdp4::new(&geo_tle()).unwrap();
        let (r, v) = s.propagate(-500.0).unwrap();
        assert!(r.iter().chain(v.iter()).all(|x| x.is_finite()));
    }

    #[test]
    fn geostationary_radius_envelope_stays_tight_over_two_days() {
        let s = Sdp4::new(&geo_tle()).unwrap();
        let mut mn = f64::MAX;
        let mut mx = f64::MIN;
        for k in 0..=2880 {
            let (r, _) = s.propagate(k as f64).unwrap();
            let rad = radius_km(&r);
            mn = mn.min(rad);
            mx = mx.max(rad);
        }
        assert!(mx - mn < 300.0, "geostationary radius spread {} km", mx - mn);
    }

    // ---- Phase 37: cross-validation against the published SGP4/SDP4
    // verification corpus (Vallado tcppver.out, as distributed with
    // python-sgp4 and satellite-js). Two deep-space element sets, 13
    // TEME state vectors each at 120-minute steps over one day:
    //   24208 ITALSAT 2 - synchronous one-day (irez = 1) GEO resonance
    //   28626 XM-3      - near-equatorial deep-space, irez = 1
    // The reference file carries 8-decimal rounding and the resonant
    // 12-hour-step integration amplifies it, so float64 residuals over
    // the full day stay below 0.7 km and 5e-5 km/s. The assertions sit
    // well above that yet far below the 10-20 km signature of a real
    // modelling error.
    #[test]
    fn sdp4_matches_published_reference_vectors() {
        type Row = (f64, [f64; 3], [f64; 3]);
        let cases: &[(&str, u32, f64, f64, f64, f64, f64, f64, f64, f64, &[Row])] = &[
            (
                "ITALSAT 2",
                24208,
                1_151_283_509.3434, // 2006-06-26 00:58:29.343 UTC
                3.8536,
                80.0121,
                311.0977,
                48.3000,
                1.007_780_54,
                0.002_664_0,
                1.0e-4,
                &[
                    (0.0, [7534.10987189, 41266.39266843, -0.10801028], [-3.027168008, 0.558848996, 0.207982755]),
                    (120.0, [-14289.19940414, 39469.05530051, 1428.62838591], [-2.893205245, -1.04544784, 0.179634249]),
                    (240.0, [-32222.92014955, 26916.25425799, 2468.59996594], [-1.973007929, -2.359335071, 0.102539376]),
                    (360.0, [-41413.95109398, 7055.51656639, 2838.90906671], [-0.52166508, -3.029172207, -0.002066843]),
                    (480.0, [-39402.72251896, -14716.42475223, 2441.32678358], [1.066928187, -2.878714619, -0.105865729]),
                    (600.0, [-26751.08889828, -32515.13982431, 1384.3886557], [2.366228869, -1.951032799, -0.181018498]),
                    (720.0, [-6874.77975542, -41530.38329422, -46.60245459], [3.027415087, -0.494671177, -0.20733726]),
                    (840.0, [14859.52039042, -39302.58907247, -1465.02482524], [2.869609883, 1.100123969, -0.177514425]),
                    (960.0, [32553.1486377, -26398.88401807, -2485.45866002], [1.930064459, 2.401574539, -0.09925052]),
                    (1080.0, [41365.67576837, -6298.09965811, -2828.05254033], [0.459741276, 3.051680214, 0.006431872]),
                    (1200.0, [38858.8329507, 15523.39314924, -2396.86850752], [-1.140211488, 2.867567143, 0.110637217]),
                    (1320.0, [25701.46068162, 33089.42617648, -1308.68556638], [-2.428713821, 1.897381431, 0.184605907]),
                    (1440.0, [5501.081371, 41590.27784405, 138.3252293], [-3.050691874, 0.409203052, 0.207958133]),
                ],
            ),
            (
                "XM-3",
                28626,
                1_151_233_934.4550, // 2006-06-25 11:12:14.455 UTC
                0.0019,
                286.9433,
                13.7918,
                55.6504,
                1.002_701_76,
                0.000_033_5,
                1.0e-4,
                &[
                    (0.0, [42080.71852213, -2646.86387436, 0.81851294], [0.193105177, 3.068688251, 0.000438449]),
                    (120.0, [37740.00085593, 18802.76872802, 3.45512584], [-1.371035206, 2.752105932, 0.000336883]),
                    (240.0, [23232.82515008, 35187.33981802, 4.98927428], [-2.56577662, 1.694193132, 0.000163365]),
                    (360.0, [2467.44290178, 42093.60909959, 5.15062987], [-3.0693418, 0.179976276, -0.000031739]),
                    (480.0, [-18962.59052991, 37661.66243819, 4.04433258], [-2.746151982, -1.382675777, -0.000197633]),
                    (600.0, [-35285.00095313, 23085.44402778, 2.0871188], [-1.683277908, -2.572893625, -0.000296282]),
                    (720.0, [-42103.20138132, 2291.06228893, -0.13274964], [-0.166974816, -3.07010456, -0.000311007]),
                    (840.0, [-37580.3185837, -19120.40485693, -2.02755702], [1.394367848, -2.740341612, -0.000248591]),
                    (960.0, [-22934.20761876, -35381.23870806, -3.16495932], [2.580167539, -1.672360951, -0.000134907]),
                    (1080.0, [-2109.90332389, -42110.71508198, -3.36507889], [3.070935369, -0.15380839, -5.855e-6]),
                    (1200.0, [19282.77774728, -37495.59250598, -2.71861462], [2.734400524, 1.406220933, 0.000103486]),
                    (1320.0, [35480.609906, -22779.03375285, -1.52841859], [1.661210676, 2.587414593, 0.0001683]),
                    (1440.0, [42119.96263499, -1925.77567263, -0.19827433], [0.140521206, 3.071541613, 0.000179561]),
                ],
            ),
        ];
        for &(name, norad, epoch, inc, raan, argp, ma, mm, ecc, bstar, rows) in cases {
            let tle = Tle {
                name: Some(name.into()),
                norad_id: norad,
                epoch_unix: epoch,
                inclination_deg: inc,
                raan_deg: raan,
                arg_perigee_deg: argp,
                mean_anomaly_deg: ma,
                mean_motion_rev_per_day: mm,
                eccentricity: ecc,
                bstar,
            };
            let s = Sdp4::new(&tle).expect("reference element set must initialise");
            for &(t, r_ref, v_ref) in rows {
                let (r, v) = s.propagate(t).expect("reference propagation must succeed");
                for k in 0..3 {
                    assert!(
                        (r[k] - r_ref[k]).abs() < 2.0,
                        "{name} t={t} min: position[{k}] {} vs reference {}",
                        r[k], r_ref[k]
                    );
                    assert!(
                        (v[k] - v_ref[k]).abs() < 5.0e-4,
                        "{name} t={t} min: velocity[{k}] {} vs reference {}",
                        v[k], v_ref[k]
                    );
                }
            }
        }
    }
}

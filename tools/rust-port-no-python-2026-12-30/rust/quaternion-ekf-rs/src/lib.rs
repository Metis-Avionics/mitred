//! Rust port of `quaternion_ekf.py` — quaternion error-state EKF (ESKF)
//! with an Euler-angle EKF baseline, for mitred 3D frame canonicalisation.
//!
//! Faithful port, function by function. Quaternions are scalar-first
//! (w, x, y, z), unit norm, rotation local -> canonical frame.
//!
//! Named divergence source vs the Python original: the 3x3 inverse here
//! is Gaussian elimination with partial pivoting; numpy uses LAPACK.
//! Matrix products use naive i-k-j loops; numpy uses BLAS summation
//! order. Both differences are ~1e-12 relative per step in f64 and are
//! exactly what the recorded-trajectory differential measures.

use std::f64::consts::PI;

pub type Vec3 = [f64; 3];
pub type Quat = [f64; 4];
pub type Mat3 = [[f64; 3]; 3];
pub type Mat6 = [[f64; 6]; 6];
pub type Mat63 = [[f64; 3]; 6]; // 6 rows x 3 cols
pub type Mat36 = [[f64; 6]; 3]; // 3 rows x 6 cols

// ------------------------------------------------------------ small linalg

fn mat_mul<const R: usize, const K: usize, const C: usize>(
    a: &[[f64; K]; R],
    b: &[[f64; C]; K],
) -> [[f64; C]; R] {
    let mut out = [[0.0; C]; R];
    for i in 0..R {
        for k in 0..K {
            let aik = a[i][k];
            for j in 0..C {
                out[i][j] += aik * b[k][j];
            }
        }
    }
    out
}

fn mat_t<const R: usize, const C: usize>(a: &[[f64; C]; R]) -> [[f64; R]; C] {
    let mut out = [[0.0; R]; C];
    for i in 0..R {
        for j in 0..C {
            out[j][i] = a[i][j];
        }
    }
    out
}

fn mat_vec<const R: usize, const C: usize>(a: &[[f64; C]; R], v: &[f64; C]) -> [f64; R] {
    let mut out = [0.0; R];
    for i in 0..R {
        for j in 0..C {
            out[i] += a[i][j] * v[j];
        }
    }
    out
}

fn mat_add<const R: usize, const C: usize>(a: &[[f64; C]; R], b: &[[f64; C]; R]) -> [[f64; C]; R] {
    let mut out = [[0.0; C]; R];
    for i in 0..R {
        for j in 0..C {
            out[i][j] = a[i][j] + b[i][j];
        }
    }
    out
}

fn mat_sub<const R: usize, const C: usize>(a: &[[f64; C]; R], b: &[[f64; C]; R]) -> [[f64; C]; R] {
    let mut out = [[0.0; C]; R];
    for i in 0..R {
        for j in 0..C {
            out[i][j] = a[i][j] - b[i][j];
        }
    }
    out
}

fn eye<const N: usize>() -> [[f64; N]; N] {
    let mut out = [[0.0; N]; N];
    for i in 0..N {
        out[i][i] = 1.0;
    }
    out
}

/// 3x3 inverse by Gaussian elimination with partial pivoting
/// (numpy's `inv` uses LAPACK LU — a named divergence source).
fn inv3(a: &Mat3) -> Mat3 {
    let mut aug = [[0.0; 6]; 3];
    for i in 0..3 {
        for j in 0..3 {
            aug[i][j] = a[i][j];
        }
        aug[i][3 + i] = 1.0;
    }
    for col in 0..3 {
        // partial pivot: largest |value| in this column at or below `col`
        let mut piv = col;
        for r in (col + 1)..3 {
            if aug[r][col].abs() > aug[piv][col].abs() {
                piv = r;
            }
        }
        if piv != col {
            aug.swap(col, piv);
        }
        let d = aug[col][col];
        for j in 0..6 {
            aug[col][j] /= d;
        }
        for r in 0..3 {
            if r != col {
                let f = aug[r][col];
                if f != 0.0 {
                    for j in 0..6 {
                        aug[r][j] -= f * aug[col][j];
                    }
                }
            }
        }
    }
    let mut out = [[0.0; 3]; 3];
    for i in 0..3 {
        for j in 0..3 {
            out[i][j] = aug[i][3 + j];
        }
    }
    out
}

fn vnorm(v: &Vec3) -> f64 {
    (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt()
}

fn vsub(a: &Vec3, b: &Vec3) -> Vec3 {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

fn vadd(a: &Vec3, b: &Vec3) -> Vec3 {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

fn vscale(a: &Vec3, s: f64) -> Vec3 {
    [a[0] * s, a[1] * s, a[2] * s]
}

// ------------------------------------------------------------- quaternions

pub fn qmul(a: &Quat, b: &Quat) -> Quat {
    let (aw, ax, ay, az) = (a[0], a[1], a[2], a[3]);
    let (bw, bx, by, bz) = (b[0], b[1], b[2], b[3]);
    [
        aw * bw - ax * bx - ay * by - az * bz,
        aw * bx + ax * bw + ay * bz - az * by,
        aw * by - ax * bz + ay * bw + az * bx,
        aw * bz + ax * by - ay * bx + az * bw,
    ]
}

pub fn qconj(q: &Quat) -> Quat {
    [q[0], -q[1], -q[2], -q[3]]
}

pub fn qnorm(q: &Quat) -> Quat {
    let n = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
    [q[0] / n, q[1] / n, q[2] / n, q[3] / n]
}

/// Rotation vector (axis * angle) -> unit quaternion.
pub fn qexp(rotvec: &Vec3) -> Quat {
    let theta = vnorm(rotvec);
    if theta < 1e-12 {
        return qnorm(&[1.0, 0.5 * rotvec[0], 0.5 * rotvec[1], 0.5 * rotvec[2]]);
    }
    let axis = vscale(rotvec, 1.0 / theta);
    let s = (theta / 2.0).sin();
    [
        (theta / 2.0).cos(),
        s * axis[0],
        s * axis[1],
        s * axis[2],
    ]
}

pub fn qlog(q_in: &Quat) -> Vec3 {
    let q = canonical_sign(&qnorm(q_in));
    let v: Vec3 = [q[1], q[2], q[3]];
    let s = vnorm(&v);
    if s < 1e-12 {
        return vscale(&v, 2.0);
    }
    vscale(&v, 2.0 * s.atan2(q[0]) / s)
}

/// Double-cover canonicalisation: q and -q are the same rotation.
/// Force w > 0; on the w == 0 equator force first nonzero vector
/// component positive. Deterministic, so canonical bytes are stable.
pub fn canonical_sign(q: &Quat) -> Quat {
    let first_nonzero = q[1..].iter().copied().find(|&c| c != 0.0).unwrap_or(0.0);
    if q[0] < 0.0 || (q[0] == 0.0 && first_nonzero < 0.0) {
        [-q[0], -q[1], -q[2], -q[3]]
    } else {
        *q
    }
}

fn round12(x: f64) -> f64 {
    (x * 1e12).round_ties_even() / 1e12
}

fn fmt_py_float(v: f64) -> String {
    // Mirror Python json.dumps float formatting for the value shapes
    // canonical quats take: integral values print as "1.0"/"-0.0",
    // others as shortest round-trip decimal (Rust Display for f64).
    if v == v.trunc() && v.is_finite() && v.abs() < 1e16 {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}

/// Canonical bytes: JSON of the canonical-signed, normalised quaternion
/// with components rounded to 12 digits (mirrors the Python
/// `canonical_bytes`, used for double-cover and determinism checks).
pub fn canonical_bytes(q: &Quat) -> Vec<u8> {
    let c = canonical_sign(&qnorm(q));
    let parts: Vec<String> = c.iter().map(|&x| fmt_py_float(round12(x))).collect();
    format!("[{}]", parts.join(", ")).into_bytes()
}

pub fn qmat(q_in: &Quat) -> Mat3 {
    let q = qnorm(q_in);
    let (w, x, y, z) = (q[0], q[1], q[2], q[3]);
    [
        [
            1.0 - 2.0 * (y * y + z * z),
            2.0 * (x * y - z * w),
            2.0 * (x * z + y * w),
        ],
        [
            2.0 * (x * y + z * w),
            1.0 - 2.0 * (x * x + z * z),
            2.0 * (y * z - x * w),
        ],
        [
            2.0 * (x * z - y * w),
            2.0 * (y * z + x * w),
            1.0 - 2.0 * (x * x + y * y),
        ],
    ]
}

pub fn skew(v: &Vec3) -> Mat3 {
    [
        [0.0, -v[2], v[1]],
        [v[2], 0.0, -v[0]],
        [-v[1], v[0], 0.0],
    ]
}

pub fn geodesic_deg(qa: &Quat, qb: &Quat) -> f64 {
    let dq = qmul(&qconj(&qnorm(qa)), &qnorm(qb));
    vnorm(&qlog(&dq)) * 180.0 / PI
}

// ------------------------------------------------------------------- Euler
// ZYX convention: yaw psi about z, pitch theta about y, roll phi about x.

pub fn euler_mat(phi: f64, theta: f64, psi: f64) -> Mat3 {
    let (cx, sx) = (phi.cos(), phi.sin());
    let (cy, sy) = (theta.cos(), theta.sin());
    let (cz, sz) = (psi.cos(), psi.sin());
    let rz: Mat3 = [[cz, -sz, 0.0], [sz, cz, 0.0], [0.0, 0.0, 1.0]];
    let ry: Mat3 = [[cy, 0.0, sy], [0.0, 1.0, 0.0], [-sy, 0.0, cy]];
    let rx: Mat3 = [[1.0, 0.0, 0.0], [0.0, cx, -sx], [0.0, sx, cx]];
    mat_mul(&mat_mul(&rz, &ry), &rx)
}

pub fn mat_to_quat(r: &Mat3) -> Quat {
    let t = r[0][0] + r[1][1] + r[2][2];
    let q: Quat;
    if t > 0.0 {
        let s = (t + 1.0).sqrt() * 2.0;
        q = [
            s / 4.0,
            (r[2][1] - r[1][2]) / s,
            (r[0][2] - r[2][0]) / s,
            (r[1][0] - r[0][1]) / s,
        ];
    } else {
        // np.argmax: first maximal diagonal index
        let mut i = 0usize;
        for k in 1..3 {
            if r[k][k] > r[i][i] {
                i = k;
            }
        }
        if i == 0 {
            let s = (1.0 + r[0][0] - r[1][1] - r[2][2]).sqrt() * 2.0;
            q = [
                (r[2][1] - r[1][2]) / s,
                s / 4.0,
                (r[0][1] + r[1][0]) / s,
                (r[0][2] + r[2][0]) / s,
            ];
        } else if i == 1 {
            let s = (1.0 + r[1][1] - r[0][0] - r[2][2]).sqrt() * 2.0;
            q = [
                (r[0][2] - r[2][0]) / s,
                (r[0][1] + r[1][0]) / s,
                s / 4.0,
                (r[1][2] + r[2][1]) / s,
            ];
        } else {
            let s = (1.0 + r[2][2] - r[0][0] - r[1][1]).sqrt() * 2.0;
            q = [
                (r[1][0] - r[0][1]) / s,
                (r[0][2] + r[2][0]) / s,
                (r[1][2] + r[2][1]) / s,
                s / 4.0,
            ];
        }
    }
    canonical_sign(&qnorm(&q))
}

/// Maps body angular rate -> Euler rates. Singular at theta = +/-90.
pub fn euler_kinematics(phi: f64, theta: f64) -> Mat3 {
    let mut ct = theta.cos();
    if ct.abs() < 1e-9 {
        ct = 1e-9 * if ct != 0.0 { ct.signum() } else { 1.0 };
    }
    let (sf, cf) = (phi.sin(), phi.cos());
    let tt = theta.sin() / ct;
    [
        [1.0, sf * tt, cf * tt],
        [0.0, cf, -sf],
        [0.0, sf / ct, cf / ct],
    ]
}

// --------------------------------------------------------------------- ESKF

pub struct QuaternionEskf {
    pub q: Quat,
    pub bias: Vec3,
    pub p: Mat6,
}

impl QuaternionEskf {
    pub fn new(q0: &Quat) -> Self {
        Self::with_p0(q0, &[0.0; 3], 1e-2)
    }

    pub fn with_p0(q0: &Quat, bias0: &Vec3, p0: f64) -> Self {
        let mut p = [[0.0; 6]; 6];
        for i in 0..6 {
            p[i][i] = p0;
        }
        QuaternionEskf {
            q: qnorm(q0),
            bias: *bias0,
            p,
        }
    }

    pub fn predict(&mut self, gyro: &Vec3, dt: f64) {
        self.predict_params(gyro, dt, 2e-4, 1e-8);
    }

    pub fn predict_params(&mut self, gyro: &Vec3, dt: f64, gyro_noise: f64, bias_rw: f64) {
        let w = vsub(gyro, &self.bias);
        self.q = qnorm(&qmul(&self.q, &qexp(&vscale(&w, dt))));
        let mut f: Mat6 = eye();
        let sk = skew(&w);
        for i in 0..3 {
            for j in 0..3 {
                f[i][j] = (if i == j { 1.0 } else { 0.0 }) - sk[i][j] * dt;
                f[i][j + 3] = if i == j { -dt } else { 0.0 };
            }
        }
        let mut qq = [[0.0; 6]; 6];
        for i in 0..3 {
            qq[i][i] = gyro_noise * dt;
            qq[i + 3][i + 3] = bias_rw * dt;
        }
        self.p = mat_add(&mat_mul(&mat_mul(&f, &self.p), &mat_t(&f)), &qq);
    }

    /// obs_local = R(q)^T ref + noise. H = [skew(z_pred), 0].
    pub fn update_vector(&mut self, ref_canonical: &Vec3, obs_local: &Vec3, noise: f64) {
        let z = mat_vec(&mat_t(&qmat(&self.q)), ref_canonical);
        let mut h: Mat36 = [[0.0; 6]; 3];
        let sk = skew(&z);
        for i in 0..3 {
            for j in 0..3 {
                h[i][j] = sk[i][j];
            }
        }
        self.update(&h, &vsub(obs_local, &z), noise);
    }

    fn update(&mut self, h: &Mat36, innov: &Vec3, noise: f64) {
        let mut r: Mat3 = [[0.0; 3]; 3];
        for i in 0..3 {
            r[i][i] = noise;
        }
        let pht: Mat63 = mat_mul(&self.p, &mat_t(h));
        let s: Mat3 = mat_add(&mat_mul(h, &pht), &r);
        let k: Mat63 = mat_mul(&pht, &inv3(&s));
        let dx = mat_vec(&k, innov);
        let i6: Mat6 = eye();
        let ikh = mat_sub(&i6, &mat_mul(&k, h));
        let krk = mat_mul(&mat_mul(&k, &r), &mat_t(&k));
        self.p = mat_add(
            &mat_mul(&mat_mul(&ikh, &self.p), &mat_t(&ikh)),
            &krk,
        ); // Joseph form
        let dtheta: Vec3 = [dx[0], dx[1], dx[2]];
        let dbias: Vec3 = [dx[3], dx[4], dx[5]];
        self.q = qnorm(&qmul(&self.q, &qexp(&dtheta)));
        self.bias = vadd(&self.bias, &dbias);
        let mut g: Mat6 = eye();
        let sk = skew(&dtheta);
        for i in 0..3 {
            for j in 0..3 {
                g[i][j] = (if i == j { 1.0 } else { 0.0 }) - 0.5 * sk[i][j];
            }
        }
        self.p = mat_mul(&mat_mul(&g, &self.p), &mat_t(&g)); // covariance reset
    }

    pub fn canonical_q(&self) -> Quat {
        canonical_sign(&self.q)
    }
}

// ---------------------------------------------------------------- Euler EKF

pub struct EulerEkf {
    pub x: [f64; 6],
    pub p: Mat6,
}

impl EulerEkf {
    pub fn new(euler0: &Vec3) -> Self {
        Self::with_p0(euler0, &[0.0; 3], 1e-2)
    }

    pub fn with_p0(euler0: &Vec3, bias0: &Vec3, p0: f64) -> Self {
        let mut p = [[0.0; 6]; 6];
        for i in 0..6 {
            p[i][i] = p0;
        }
        EulerEkf {
            x: [euler0[0], euler0[1], euler0[2], bias0[0], bias0[1], bias0[2]],
            p,
        }
    }

    pub fn q(&self) -> Quat {
        mat_to_quat(&euler_mat(self.x[0], self.x[1], self.x[2]))
    }

    pub fn predict(&mut self, gyro: &Vec3, dt: f64) {
        self.predict_params(gyro, dt, 2e-4, 1e-8);
    }

    pub fn predict_params(&mut self, gyro: &Vec3, dt: f64, gyro_noise: f64, bias_rw: f64) {
        let (phi, theta) = (self.x[0], self.x[1]);
        let e = euler_kinematics(phi, theta);
        let w: Vec3 = [gyro[0] - self.x[3], gyro[1] - self.x[4], gyro[2] - self.x[5]];
        let rates = mat_vec(&e, &w);
        let mut f: Mat6 = eye();
        let eps = 1e-6;
        for j in 0..2 {
            let mut xp = self.x;
            xp[j] += eps;
            let rp = mat_vec(&euler_kinematics(xp[0], xp[1]), &w);
            for i in 0..3 {
                f[i][j] = (rp[i] - rates[i]) / eps * dt;
            }
        }
        for i in 0..3 {
            for j in 0..3 {
                f[i][j + 3] = -e[i][j] * dt;
            }
        }
        for i in 0..3 {
            self.x[i] += rates[i] * dt;
        }
        let mut qq = [[0.0; 6]; 6];
        for i in 0..3 {
            qq[i][i] = gyro_noise * dt;
            qq[i + 3][i + 3] = bias_rw * dt;
        }
        self.p = mat_add(&mat_mul(&mat_mul(&f, &self.p), &mat_t(&f)), &qq);
    }

    pub fn update_vector(&mut self, ref_canonical: &Vec3, obs_local: &Vec3, noise: f64) {
        let hfun = |x: &[f64; 6]| -> Vec3 {
            mat_vec(&mat_t(&euler_mat(x[0], x[1], x[2])), ref_canonical)
        };
        let z = hfun(&self.x);
        let mut h: Mat36 = [[0.0; 6]; 3];
        let eps = 1e-6;
        for j in 0..3 {
            let mut xp = self.x;
            xp[j] += eps;
            let hp = hfun(&xp);
            for i in 0..3 {
                h[i][j] = (hp[i] - z[i]) / eps;
            }
        }
        let mut r: Mat3 = [[0.0; 3]; 3];
        for i in 0..3 {
            r[i][i] = noise;
        }
        let pht: Mat63 = mat_mul(&self.p, &mat_t(&h));
        let s: Mat3 = mat_add(&mat_mul(&h, &pht), &r);
        let k: Mat63 = mat_mul(&pht, &inv3(&s));
        let innov = vsub(obs_local, &z);
        let dx = mat_vec(&k, &innov);
        for i in 0..6 {
            self.x[i] += dx[i];
        }
        let i6: Mat6 = eye();
        let ikh = mat_sub(&i6, &mat_mul(&k, &h));
        let krk = mat_mul(&mat_mul(&k, &r), &mat_t(&k));
        self.p = mat_add(&mat_mul(&mat_mul(&ikh, &self.p), &mat_t(&ikh)), &krk);
    }
}

// ------------------------------------------------------------- trajectory

/// Orientation trajectory: ZYX with pitch sweeping 0.2 -> 0.2+0.45t rad,
/// crossing the +90 deg gimbal point at ~3.1 s (port of `true_quat`).
pub fn true_quat(t: f64) -> Quat {
    let psi = 0.4 * (0.5 * t).sin();
    let theta = 0.2 + 0.45 * t;
    let phi = 0.3 * (0.7 * t).cos();
    qmul(
        &qexp(&[0.0, 0.0, psi]),
        &qmul(&qexp(&[0.0, theta, 0.0]), &qexp(&[phi, 0.0, 0.0])),
    )
}

/// Rotate a local-frame observation into the canonical frame.
pub fn canonicalise(local_vec: &Vec3, q_frame: &Quat) -> Vec3 {
    mat_vec(&qmat(q_frame), local_vec)
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    #[test]
    fn qexp_qlog_roundtrip() {
        let cases: [Vec3; 5] = [
            [0.3, -0.2, 0.1],
            [1.0, 0.5, -0.25],
            [0.0, 0.0, 0.0],
            [1e-9, -2e-9, 0.5e-9], // small-angle branch
            [-1.2, 0.9, 0.4],     // angle ~1.86 rad < pi, canonical branch safe
        ];
        for rv in cases {
            let back = qlog(&qexp(&rv));
            for i in 0..3 {
                assert!(close(back[i], rv[i], 1e-12), "rv={rv:?} back={back:?}");
            }
        }
    }

    #[test]
    fn qlog_qexp_roundtrip() {
        let q = qexp(&[0.4, -0.7, 0.2]);
        let back = qexp(&qlog(&q));
        let qc = canonical_sign(&q);
        for i in 0..4 {
            assert!(close(back[i], qc[i], 1e-12), "q={q:?} back={back:?}");
        }
    }

    #[test]
    fn double_cover_canonical_bytes_equal() {
        let quats: [Quat; 4] = [
            qexp(&[0.3, -0.2, 0.1]),
            qexp(&[2.5, 0.5, -1.0]),
            [0.0, -1.0, 0.0, 0.0], // w == 0 equator, negative first component
            [0.0, 0.0, 0.0, -1.0], // w == 0 equator, later component
        ];
        for q in quats {
            let neg = [-q[0], -q[1], -q[2], -q[3]];
            assert_eq!(canonical_bytes(&q), canonical_bytes(&neg), "q={q:?}");
            assert_eq!(canonical_sign(&q), canonical_sign(&neg), "q={q:?}");
        }
    }

    #[test]
    fn canonicalisation_spread_exact() {
        // Same entity seen from rotated local frames canonicalises to
        // the same vector (exact, noiseless) — mirrors the Python
        // benchmark's canonicalisation_spread_exact check, with fixed
        // frames in place of the seeded RNG draws.
        let v_can: Vec3 = {
            let v = [0.2672612419124244, 0.5345224838248488, 0.8017837257372732];
            vscale(&v, 1.0 / vnorm(&v))
        };
        let frames: [Vec3; 5] = [
            [0.3, -0.2, 0.1],
            [-0.8, 0.4, 0.9],
            [1.5, -1.0, 0.3],
            [0.05, 2.2, -0.7],
            [-2.0, -0.5, 1.1],
        ];
        let mut spread = 0.0f64;
        for rv in frames {
            let qf = qexp(&rv);
            let local = mat_vec(&mat_t(&qmat(&qf)), &v_can);
            let rec = canonicalise(&local, &qf);
            spread = spread.max(vnorm(&vsub(&rec, &v_can)));
        }
        assert!(spread < 1e-12, "spread={spread:e}");
    }

    #[test]
    fn geodesic_known_angles() {
        let id: Quat = [1.0, 0.0, 0.0, 0.0];
        assert!(close(geodesic_deg(&id, &id), 0.0, 1e-12));
        let q90 = qexp(&[0.0, 0.0, PI / 2.0]);
        assert!(close(geodesic_deg(&id, &q90), 90.0, 1e-9));
        // double cover: geodesic to -q is the same
        let q = qexp(&[0.3, -0.2, 0.1]);
        let neg = [-q[0], -q[1], -q[2], -q[3]];
        assert!(close(geodesic_deg(&id, &neg), geodesic_deg(&id, &q), 1e-12));
    }

    #[test]
    fn mat_to_quat_roundtrip() {
        for (phi, theta, psi) in [
            (0.3, 0.5, -0.2),
            (-0.4, 1.2, 0.9),
            (0.1, -1.4, 2.0),
            (2.9, 0.2, -2.8),
        ] {
            let q1 = mat_to_quat(&euler_mat(phi, theta, psi));
            let q2 = mat_to_quat(&qmat(&q1));
            for i in 0..4 {
                assert!(close(q1[i], q2[i], 1e-12), "q1={q1:?} q2={q2:?}");
            }
        }
    }

    #[test]
    fn inv3_known_matrix() {
        let a: Mat3 = [[2.0, 0.5, -1.0], [0.3, 3.0, 0.7], [-0.2, 1.0, 4.0]];
        let prod = mat_mul(&a, &inv3(&a));
        for i in 0..3 {
            for j in 0..3 {
                let want = if i == j { 1.0 } else { 0.0 };
                assert!(close(prod[i][j], want, 1e-12), "prod={prod:?}");
            }
        }
    }

    /// One noiseless synthetic trial (exact gyro from qlog differences,
    /// exact vector observations) over the gimbal-crossing trajectory.
    fn synthetic_run() -> (Vec<u8>, Vec<f64>) {
        let dt = 0.02;
        let refs: [Vec3; 2] = [[0.0, 0.0, 1.0], [1.0, 0.0, 0.0]];
        let bias_true: Vec3 = [0.01, -0.008, 0.006];
        let mut q_true = true_quat(0.0);
        let q_init = qnorm(&qmul(&q_true, &qexp(&[0.05, -0.04, 0.03])));
        let mut eskf = QuaternionEskf::new(&q_init);
        let mut errs = Vec::new();
        for k in 0..600 {
            let t = k as f64 * dt;
            let q_next = true_quat(t + dt);
            let w = vscale(&qlog(&qmul(&qconj(&q_true), &q_next)), 1.0 / dt);
            let gyro = vadd(&vadd(&w, &bias_true), &[0.0; 3]);
            q_true = q_next;
            eskf.predict(&gyro, dt);
            for r in refs {
                let obs = mat_vec(&mat_t(&qmat(&q_true)), &r);
                eskf.update_vector(&r, &obs, 1e-4);
            }
            errs.push(geodesic_deg(&eskf.q, &q_true));
        }
        (canonical_bytes(&eskf.canonical_q()), errs)
    }

    #[test]
    fn determinism_same_run_identical_bytes() {
        let (bytes_a, errs_a) = synthetic_run();
        let (bytes_b, errs_b) = synthetic_run();
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(errs_a, errs_b);
    }

    #[test]
    fn eskf_noiseless_tracks_truth() {
        let (_, errs) = synthetic_run();
        // after the initial transient the noiseless ESKF must sit well
        // under a degree even across the gimbal crossing
        let worst_late = errs[100..].iter().copied().fold(0.0f64, f64::max);
        assert!(worst_late < 0.5, "worst late err = {worst_late} deg");
    }
}

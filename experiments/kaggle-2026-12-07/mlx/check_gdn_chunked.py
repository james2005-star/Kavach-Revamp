"""Check gdn_chunked.gated_delta_chunked against mlx-lm's own token-by-token loop (gated_delta_ops):
outputs, final state and gradients, on random inputs shaped like Qwen3.5-4B's layers (q/k L2-normalised as in
the model). Prints the largest relative differences; float32 throughout, so they should be ~1e-5 or smaller."""
import mlx.core as mx
import mlx.nn as nn
from mlx_lm.models import gated_delta as gd
from gdn_chunked import gated_delta_chunked

def rel(a, b):
    return float(mx.max(mx.abs(a - b)) / (mx.max(mx.abs(b)) + 1e-12))

mx.random.seed(1)
ok = True
for T in (1, 63, 64, 65, 200, 517):
    B, Hk, Hv, Dk, Dv = 1, 2, 4, 128, 128
    q = mx.random.normal((B, T, Hk, Dk)); k = mx.random.normal((B, T, Hk, Dk)); v = mx.random.normal((B, T, Hv, Dv))
    if T == 517:   # hard case, like real layers: nearly identical keys, beta near 1, almost no decay
        k = mx.random.normal((B, 1, Hk, Dk)) + 0.05 * k
    q, k = gd.normalize_qk(q, k, inv_scale=Dk ** -0.5, eps=1e-6)
    a = mx.random.normal((B, T, Hv)) - (8.0 if T == 517 else 0.0); b = mx.random.normal((B, T, Hv)) + (4.0 if T == 517 else 0.0)
    A_log = mx.random.normal((Hv,)) * 0.5 + (6.0 if T == 200 else 0.0)   # T=200: decay underflows to 0
    dt_bias = mx.random.normal((Hv,)) * 0.5
    R = mx.random.normal((B, T, Hv, Dv))

    def f_ref(q, k, v, a, b):
        g = gd.compute_g(A_log, a, dt_bias); beta = mx.sigmoid(b)
        y, s = gd.gated_delta_ops(q, k, v, g, beta, None, None)
        return (y * R).sum() + s.sum(), (y, s)
    def f_new(q, k, v, a, b):
        logg = -mx.exp(A_log) * nn.softplus(a + dt_bias); beta = mx.sigmoid(b)
        y, s = gated_delta_chunked(q, k, v, logg, beta, None)
        return (y * R).sum() + s.sum(), (y, s)
    (l1, (y1, s1)), g1 = mx.value_and_grad(f_ref, argnums=(0, 1, 2, 3, 4))(q, k, v, a, b)
    (l2, (y2, s2)), g2 = mx.value_and_grad(f_new, argnums=(0, 1, 2, 3, 4))(q, k, v, a, b)
    d = dict(y=rel(y2, y1), state=rel(s2, s1), **{f"grad_{n}": rel(x2, x1) for n, x1, x2 in zip("qkvab", g1, g2)})
    worst = max(d.values()); ok &= worst < 1e-3
    print(f"T={T:4d}  worst relative difference {worst:.2e}  ", {k_: f"{v_:.1e}" for k_, v_ in d.items()})
print("PASS" if ok else "FAIL")

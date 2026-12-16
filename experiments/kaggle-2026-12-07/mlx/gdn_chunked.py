"""Chunked gated delta rule for TRAINING Qwen3.5's linear-attention layers in MLX.

mlx-lm runs these layers with a fast Metal kernel at inference, but in training mode it falls back to a Python
loop over every token (no gradient for the kernel), which makes a 4B training step take minutes on a laptop.
This file gives the same recurrence in the standard chunked form (chunks of 64 tokens; the form used in training by
flash-linear-attention and by the PyTorch reference torch_chunk_gated_delta_rule in transformers, i.e. by the
A100 runs). Same maths, different order of operations; it is checked against mlx-lm's own loop in
check_gdn_chunked.py.

Recurrence (per head; S is Dv x Dk; g_t is the decay factor, beta_t in [0, 1]):
    S_t = g_t S_{t-1} + beta_t (v_t - g_t S_{t-1} k_t) k_t^T,      y_t = S_t q_t
Within a chunk the unit lower-triangular system (I + M) is inverted by forward substitution.
"""
import math
import mlx.core as mx
import mlx.nn as nn
import mlx_lm.models.qwen3_5 as qwen3_5
from mlx_lm.models import gated_delta as gd

CHUNK = 64
_original = qwen3_5.gated_delta_update


def gated_delta_chunked(q, k, v, logg, beta, state=None):
    """q, k: [B, T, Hk, Dk]; v: [B, T, Hv, Dv]; logg (log of the decay g, <= 0), beta: [B, T, Hv];
    state: [B, Hv, Dv, Dk] or None. The log-decay is passed directly because g itself underflows to 0 in float32."""
    B, T, Hk, Dk = q.shape
    Hv, Dv = v.shape[-2:]
    out_dtype = q.dtype
    if (r := Hv // Hk) > 1:
        q = mx.repeat(q, r, -2); k = mx.repeat(k, r, -2)
    f32 = mx.float32
    # to [B, H, T, d]
    q, k, v = (x.astype(f32).transpose(0, 2, 1, 3) for x in (q, k, v))
    logg = logg.astype(f32).transpose(0, 2, 1)               # [B, H, T]
    beta = beta.astype(f32).transpose(0, 2, 1)
    pad = (-T) % CHUNK
    if pad:
        zp = lambda x: mx.pad(x, [(0, 0), (0, 0), (0, pad)] + [(0, 0)] * (x.ndim - 3))
        q, k, v, logg, beta = zp(q), zp(k), zp(v), zp(logg), zp(beta)
    N = (T + pad) // CHUNK
    C = CHUNK
    q, k, v = (x.reshape(B, Hv, N, C, x.shape[-1]) for x in (q, k, v))
    logg, beta = logg.reshape(B, Hv, N, C), beta.reshape(B, Hv, N, C)

    G = mx.cumsum(logg, axis=-1)                               # log of decay from chunk start through t
    tril = mx.tril(mx.ones((C, C), dtype=mx.bool_))
    stril = mx.tril(mx.ones((C, C), dtype=mx.bool_), k=-1)
    Ldec = mx.where(tril, mx.exp(mx.where(tril, G[..., :, None] - G[..., None, :], 0.0)), 0.0)   # [.., C, C]
    kb = k * beta[..., None]
    vb = v * beta[..., None]
    M = mx.where(stril, (kb @ k.swapaxes(-1, -2)) * Ldec, 0.0)
    # Tinv = (I + M)^{-1} by forward substitution, row by row (as flash-linear-attention does): row i = e_i - M[i, :i] Tinv[:i]
    eye = mx.eye(C, dtype=f32)
    rows = [mx.broadcast_to(eye[0], M.shape[:-2] + (C,))]
    for i in range(1, C):
        prev = mx.stack(rows, axis=-2)                         # [.., i, C]
        rows.append(eye[i] - (M[..., i:i + 1, :i] @ prev)[..., 0, :])
    Tinv = mx.stack(rows, axis=-2)
    U = Tinv @ vb                                              # [.., C, Dv]
    W = Tinv @ (kb * mx.exp(G)[..., None])                     # [.., C, Dk]
    Aqk = mx.where(tril, (q @ k.swapaxes(-1, -2)) * Ldec, 0.0)

    S = mx.zeros((B, Hv, Dk, Dv), dtype=f32) if state is None else state.astype(f32).swapaxes(-1, -2)
    outs = []
    for i in range(N):
        Gi = G[:, :, i]                                        # [B, H, C]
        vnew = U[:, :, i] - W[:, :, i] @ S                     # [B, H, C, Dv]
        o = (q[:, :, i] * mx.exp(Gi)[..., None]) @ S + Aqk[:, :, i] @ vnew
        outs.append(o)
        glast = Gi[..., -1:]                                   # [B, H, 1]
        S = S * mx.exp(glast)[..., None] + (k[:, :, i] * mx.exp(glast - Gi)[..., None]).swapaxes(-1, -2) @ vnew
    y = mx.stack(outs, axis=2).reshape(B, Hv, N * C, Dv)[:, :, :T]
    return y.transpose(0, 2, 1, 3).astype(out_dtype), S.swapaxes(-1, -2)


def gated_delta_update_train(q, k, v, a, b, A_log, dt_bias, state=None, mask=None, *, use_kernel=True,
                             lower_bound=None, allow_neg_eigval=False):
    """Drop-in for qwen3_5.gated_delta_update: the chunked form only in training mode (use_kernel=False) for a
    single unmasked sequence; everything else goes to mlx-lm's own function."""
    if use_kernel or mask is not None or lower_bound is not None or allow_neg_eigval:
        return _original(q, k, v, a, b, A_log, dt_bias, state, mask, use_kernel=use_kernel,
                         lower_bound=lower_bound, allow_neg_eigval=allow_neg_eigval)
    beta = mx.sigmoid(b)
    logg = -mx.exp(A_log.astype(mx.float32)) * nn.softplus(a + dt_bias)   # = log(compute_g(...)), without underflow
    return gated_delta_chunked(q, k, v, logg, beta, state)


def install():
    qwen3_5.gated_delta_update = gated_delta_update_train

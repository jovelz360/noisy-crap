cbuffer TempestParams : register(b0) {
    uint4 frame_seed;
    float lsb_amplitude;
    float edge_soften;
    uint frame_index;
    float pad0;
};

struct VSOut {
    float4 pos : SV_Position;
};

VSOut VSMain(uint vid : SV_VertexID) {
    VSOut o;
    // Full-screen triangle covering clip space with zero vertex buffer
    float2 uv = float2((vid << 1) & 2, vid & 2);
    o.pos = float4(uv * float2(2.0, -2.0) + float2(-1.0, 1.0), 0.0, 1.0);
    return o;
}

uint pcg_hash(uint v) {
    uint state = v * 747796405u + 2891336453u;
    uint word = ((state >> ((state >> 28u) + 4u)) ^ state) * 277803737u;
    return (word >> 22u) ^ word;
}

float hash_to_unit(uint h) {
    return (float)(h & 0x00FFFFFFu) * (1.0 / 16777216.0);
}

float4 PSMain(VSOut input) : SV_Target {
    uint px = (uint)input.pos.x;
    uint py = (uint)input.pos.y;

    uint base = pcg_hash(px ^ (py * 0x9E3779B9u) ^ frame_index ^ frame_seed.x);
    uint hr = pcg_hash(base ^ frame_seed.y ^ 0xA3C59AC3u);
    uint hg = pcg_hash(base ^ frame_seed.z ^ 0x5B2E9D17u);
    uint hb = pcg_hash(base ^ frame_seed.w ^ 0xC9E17A4Fu);

    float3 dither = float3(
        hash_to_unit(hr),
        hash_to_unit(hg),
        hash_to_unit(hb)
    );

    // 1. Temporal LSB Dithering (directly in premultiplied color space so 8-bit backbuffer
    //    preserves 0..=2 LSB per-channel stochastic modulation instead of squaring alpha).
    float lsb_amp = saturate(lsb_amplitude);
    float3 dither_premul = dither * lsb_amp;
    float alpha = lsb_amp;

    // 2. Edge Softening Harmonic Attenuation: subtle spatial phase-damped checkerboard
    //    bounded to <= 0.035 opacity with wide enough phase separation (0.70 vs 0.30)
    //    to survive 8-bit UNORM quantization without darkening/smearing text.
    if (edge_soften > 0.0001) {
        float spatial_phase = (((px ^ py) & 1u) == 0u) ? 0.70 : 0.30;
        float soften_alpha = clamp(edge_soften * 0.035, 0.0, 0.035);
        alpha = saturate(max(alpha, soften_alpha));
        dither_premul = min(
            dither_premul + float3(spatial_phase, spatial_phase, spatial_phase) * soften_alpha,
            float3(alpha, alpha, alpha)
        );
    }

    return float4(dither_premul, alpha);
}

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

    // 1. Temporal LSB Dithering: decorrelates pixel-clock LSBs each refresh frame
    float3 rgb = dither * lsb_amplitude;
    float alpha = saturate(lsb_amplitude);

    // 2. Edge Softening Harmonic Attenuation: subtle spatial phase-damped low-pass
    //    bounded to <= 0.035 opacity so text remains crisp while attenuating sharp
    //    high-contrast VHF/UHF display-cable harmonics.
    if (edge_soften > 0.0001) {
        float spatial_phase = (((px ^ py) & 1u) == 0u) ? 0.55 : 0.45;
        float soften_alpha = clamp(edge_soften * 0.035, 0.0, 0.035);
        float3 neutral_lpf = float3(spatial_phase, spatial_phase, spatial_phase);
        rgb = lerp(rgb, neutral_lpf, 0.5);
        alpha = max(alpha, soften_alpha);
    }

    // Premultiplied alpha output for DWM layered/transparent compositing
    return float4(rgb * alpha, alpha);
}

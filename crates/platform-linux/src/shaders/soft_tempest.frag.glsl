#version 300 es
precision highp float;
precision highp int;

uniform uvec4 u_frame_seed;
uniform float u_lsb_amplitude;
uniform float u_edge_soften;
uniform uint u_frame_index;

out vec4 frag_color;

uint pcg_hash(uint v) {
    uint state = v * 747796405u + 2891336453u;
    uint word = ((state >> ((state >> 28u) + 4u)) ^ state) * 277803737u;
    return (word >> 22u) ^ word;
}

float hash_to_unit(uint h) {
    return float(h & 0x00FFFFFFu) * (1.0 / 16777216.0);
}

void main() {
    uint px = uint(gl_FragCoord.x);
    uint py = uint(gl_FragCoord.y);

    uint base = pcg_hash(px ^ (py * 0x9E3779B9u) ^ u_frame_index ^ u_frame_seed.x);
    uint hr = pcg_hash(base ^ u_frame_seed.y ^ 0xA3C59AC3u);
    uint hg = pcg_hash(base ^ u_frame_seed.z ^ 0x5B2E9D17u);
    uint hb = pcg_hash(base ^ u_frame_seed.w ^ 0xC9E17A4Fu);

    vec3 dither = vec3(
        hash_to_unit(hr),
        hash_to_unit(hg),
        hash_to_unit(hb)
    );

    // 1. Temporal LSB Dithering (directly in premultiplied space so 8-bit RGBA8 backbuffers
    //    preserve full 1..=2 LSB per-channel randomization without alpha squaring).
    float lsb_amp = clamp(u_lsb_amplitude, 0.0, 1.0);
    vec3 dither_premul = dither * lsb_amp;
    float alpha = lsb_amp;

    // 2. Edge Softening Harmonic Attenuation: subtle spatial checkerboard phase (0.70 vs 0.30)
    //    bounded <= 0.035 opacity so both phases survive 8-bit UNORM quantization.
    if (u_edge_soften > 0.0001) {
        float spatial_phase = (((px ^ py) & 1u) == 0u) ? 0.70 : 0.30;
        float soften_alpha = clamp(u_edge_soften * 0.035, 0.0, 0.035);
        alpha = clamp(max(alpha, soften_alpha), 0.0, 1.0);
        dither_premul = min(
            dither_premul + vec3(spatial_phase) * soften_alpha,
            vec3(alpha)
        );
    }

    frag_color = vec4(dither_premul, alpha);
}

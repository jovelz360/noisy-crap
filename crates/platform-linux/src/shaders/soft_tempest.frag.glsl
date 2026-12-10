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

    // 1. Temporal LSB Dithering: decorrelates pixel-clock LSBs each refresh frame
    vec3 rgb = dither * u_lsb_amplitude;
    float alpha = clamp(u_lsb_amplitude, 0.0, 1.0);

    // 2. Edge Softening Harmonic Attenuation: subtle spatial phase-damped low-pass
    //    bounded to <= 0.035 opacity so text stays crisp while attenuating steep
    //    high-contrast VHF/UHF display-cable harmonics.
    if (u_edge_soften > 0.0001) {
        float spatial_phase = (((px ^ py) & 1u) == 0u) ? 0.55 : 0.45;
        float soften_alpha = clamp(u_edge_soften * 0.035, 0.0, 0.035);
        vec3 neutral_lpf = vec3(spatial_phase);
        rgb = mix(rgb, neutral_lpf, 0.5);
        alpha = max(alpha, soften_alpha);
    }

    // Premultiplied alpha output for Wayland/X11 compositor blending
    frag_color = vec4(rgb * alpha, alpha);
}

/** PattN F&F values. cipherSuites is the published F&F list (semi-python). */

export const FF_CIPHERS =
  "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:" +
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:" +
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:" +
  "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:" +
  "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:" +
  "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256";

/** finalMask preset tlshello-0-len — empty TLS record, then the PattN split. */
export const TLSHELLO_0_LEN = {
  tcp: [
    {
      type: "fragment",
      settings: {
        packets: "tlshello",
        lengths: ["0", "104", "1"],
        delays: ["0"],
        maxSplit: "0",
      },
    },
    {
      type: "fragment",
      settings: {
        packets: "1-1",
        lengths: ["114", "1"],
        delays: ["1"],
        maxSplit: "11",
      },
    },
  ],
} as const;

export const DECOY_DIAL = "Decoy222.auto.chatgpt.com";
export const OOB_DIAL = "oob.0";

export const DEFAULT_IPV4 = "188.114.99.0";
export const IPV4_PRESETS = [DEFAULT_IPV4, "188.114.98.0"] as const;

export const DEFAULT_IPV6 = "2a06:98c1:3101::6812:202f";
export const IPV6_PRESETS = [DEFAULT_IPV6, "2606:4700:4408::ac40:9bd1"] as const;

export const METHOD_MIN: Record<"ff" | "decoy" | "ipv6", string> = {
  ff: "26.10.27",
  decoy: "26.12.14",
  ipv6: "26.12.14",
};

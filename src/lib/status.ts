export type LineState = "works" | "shaky" | "held";

export type Opener = {
  address: string;
  state: LineState;
};

/** MASQUE H3 STUN openers reported for the Hamrah Aval firewall. */
export const MCI_H3_OPENERS: Opener[] = [
  { address: "162.159.198.1", state: "shaky" },
  { address: "162.159.199.2", state: "shaky" },
  { address: "162.159.198.2", state: "works" },
  { address: "162.159.199.1", state: "works" },
  { address: "2606:4700:103::1", state: "works" },
  { address: "2606:4700:103::2", state: "works" },
];

export const MCI_H3_PORTS = ["8095", "1701", "4500", "4443", "8443", "500", "443"];

export const MCI_H2_SNI = "www.chess.com";

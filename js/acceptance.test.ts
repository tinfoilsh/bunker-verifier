import { expect, test } from "bun:test";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  attestedHostKey,
  attestedSessionKey,
  sandboxImage,
  verifySandbox,
} from "./index";
import cases from "../testdata/acceptance.json";
import template from "../testdata/browser/sandbox-config.json";

const config = await Bun.file(
  new URL("../testdata/release-v0.1.61/rendered.json", import.meta.url),
).text();
const templates = [JSON.stringify(template)];
const expected = {
  owner: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwner1",
  instance_id: "11111111-1111-4111-8111-111111111111",
  mode: "perimeterless",
} as const;
const expectedImage =
  "ghcr.io/tinfoilsh/confidential-agent-sandbox@sha256:e023c7961fea9ee1d1118008b152dba5b6687ec0a16dc7e6f41ba189bdcef767";

for (const tc of cases) {
  test(tc.name, () => {
    if (tc.from) expect(config.split(tc.from)).toHaveLength(2);
    const rendered = tc.from ? config.replace(tc.from, tc.to) : config;
    const check = () =>
      sandboxImage(templates, new TextEncoder().encode(rendered), expected);
    if (tc.accept) expect(check()).toBe(expectedImage);
    else expect(check).toThrow();
  });
}

test("a custom image needs explicit approval and pins the same bytes", async () => {
  const image = expectedImage.replace(
    "tinfoilsh/confidential-agent-sandbox",
    "example/custom",
  );
  const custom = config.replace(expectedImage, image);
  const bytes = new TextEncoder().encode(custom);
  const row = {
    domain: "bunker.example",
    config: custom,
    connections: {
      production: {
        url: "https://bunker.example",
        config_name: "",
        config_digest: bytesToHex(sha256(bytes)),
      },
    },
  };
  const signal = new AbortController().signal;
  await expect(
    verifySandbox(row, templates, "", expected, signal),
  ).rejects.toThrow("approval");
  await expect(
    verifySandbox(row, templates, "", expected, signal, () => false),
  ).rejects.toThrow("approval");
  const target = await verifySandbox(
    row,
    templates,
    "",
    expected,
    signal,
    (value) => value === image,
  );
  expect(target.verifier).toEqual({
    embeddedReferences: { config: { bytes } },
  });
});

test("each protocol uses its own attested key", () => {
  const keys = new Map([
    ["host-ssh", "302a300506032b6570032100" + "01".repeat(32)],
    ["owner-session", "302a300506032b656e032100" + "02".repeat(32)],
  ]);
  const evidence = { cryptoMaterialData: (id: string) => keys.get(id) };
  expect(attestedHostKey(evidence)).toEqual(new Uint8Array(32).fill(1));
  expect(attestedSessionKey(evidence)).toEqual(new Uint8Array(32).fill(2));
  keys.set("owner-session", keys.get("host-ssh")!);
  expect(() => attestedSessionKey(evidence)).toThrow();
  expect(() => attestedHostKey(undefined)).toThrow();
});

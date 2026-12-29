import { expect, spyOn, test } from "bun:test";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import canonicalize from "canonicalize";
import { parse, stringify } from "yaml";
import {
  attestedHostKey,
  attestedSessionKey,
  measuredEnv,
  monitorDigest,
  sandboxImage,
  strictYAML,
  verifyMonitor,
  verifySandbox,
} from "./index";
import cases from "../testdata/acceptance.json";
import monitorProof from "../testdata/browser/monitor-build.json";
import sandboxProof from "../testdata/release-v0.1.61/image-proof.json";
import templateProof from "../testdata/release-v0.1.61/template-proof.json";
import monitorImageProof from "../testdata/release-monitor-v0.1.95/image-proof.json";
import monitorTemplateProof from "../testdata/release-monitor-v0.1.95/template-proof.json";

const config = await Bun.file(
  new URL("../testdata/release-v0.1.61/rendered.json", import.meta.url),
).text();
const releaseYAML = await Bun.file(
  new URL("../testdata/release-v0.1.61/tinfoil-config.yml", import.meta.url),
).text();
const template = parse(releaseYAML);
const templates = [releaseYAML];
const expected = {
  owner: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwner1",
  instance_id: "11111111-1111-4111-8111-111111111111",
  mode: "perimeterless",
} as const;
const expectedImage =
  "ghcr.io/tinfoilsh/confidential-agent-sandbox@sha256:e023c7961fea9ee1d1118008b152dba5b6687ec0a16dc7e6f41ba189bdcef767";
const encode = (raw: string) => new TextEncoder().encode(raw);
const registry = "https://registry.tinfoil.sh/scopes/" + "0".repeat(32);
const release = {
  repo: "tinfoilsh/confidential-agent-sandbox",
  current_tag: "v0.1.61",
};
const monitorYAML = await Bun.file(
  new URL(
    "../testdata/release-monitor-v0.1.95/tinfoil-config.yml",
    import.meta.url,
  ),
).text();
// Serves a published release, sandbox v0.1.61 by default, and each image proof in turn.
const releaseFetch = (
  imageProofs: object[] = [],
  yaml = releaseYAML,
  yamlProof: object = templateProof,
) =>
  spyOn(globalThis, "fetch").mockImplementation((async (url: string) => {
    const digest = bytesToHex(sha256(encode(yaml)));
    if (url.startsWith("https://raw.githubusercontent.com/"))
      return new Response(yaml);
    if (url.endsWith("/releases/latest"))
      return Response.json({ tag_name: release.current_tag });
    if (url.includes("/releases/tags/"))
      return Response.json({
        assets: [{ name: "tinfoil-config.yml", digest: `sha256:${digest}` }],
      });
    if (url.endsWith(digest)) return Response.json(yamlProof);
    return Response.json(imageProofs.shift());
  }) as typeof fetch);
const rowFor = (config: string) => ({
  ...release,
  domain: "example.test",
  config,
  connections: {
    production: {
      url: "https://example.test",
      config_name: "/acme/test/release",
      config_digest: bytesToHex(sha256(encode(config))),
    },
  },
});

for (const tc of cases) {
  test(tc.name, () => {
    if (tc.from) expect(config.split(tc.from)).toHaveLength(2);
    const rendered = tc.from
      ? config.replace(tc.from, tc.to)
      : config + (tc.to ?? "");
    const check = () =>
      sandboxImage(templates, new TextEncoder().encode(rendered), expected);
    if (tc.accept) expect(check()).toBe(expectedImage);
    else expect(check).toThrow();
  });
}

test("a modern guest requires its canonical JSON bytes", () => {
  for (const raw of [
    stringify(JSON.parse(config)),
    "\uFEFF" + config,
    config.replace("AAAAIOwner1", "AAAAIOwner1 \\ud800"),
    config + " ".repeat(1 << 20),
  ])
    expect(() => sandboxImage(templates, encode(raw), expected)).toThrow();
});

test("legacy guest bindings use a single plain YAML document", () => {
  const legacy = {
    ...JSON.parse(config),
    "cvm-version":
      "0.15.3-rc.1@sha256:ddd2e76a629df1bd4ec507441a387ac5db010ebc1bda3e372756e095df8692eb",
  };
  const raw = stringify(legacy);
  const source = stringify({
    ...template,
    "cvm-version": legacy["cvm-version"],
  });
  expect(sandboxImage([source], encode(raw), expected)).toBe(expectedImage);
  const earlierYAML = stringify({
    ...legacy,
    "cvm-version":
      "0.15.4@sha256:0000000000000000000000000000000000000000000000000000000000000000",
  });
  expect(measuredEnv(earlierYAML).SANDBOX_OWNER_PUBLIC_KEY).toBe(
    expected.owner,
  );
  expect(() => sandboxImage([source], encode(earlierYAML), expected)).toThrow(
    "unexpected cvm-version",
  );
  const rc0YAML = stringify({ ...legacy, "cvm-version": "0.15.5-rc.0" });
  expect(measuredEnv(rc0YAML).SANDBOX_OWNER_PUBLIC_KEY).toBe(expected.owner);
  for (const modern of ["0.15.5-rc.1", "0.15.5-rc.2", "0.15.5", "not-semver"]) {
    const rawYAML = stringify({ ...legacy, "cvm-version": modern });
    if (modern === "not-semver")
      expect(measuredEnv(rawYAML).SANDBOX_OWNER_PUBLIC_KEY).toBe(
        expected.owner,
      );
    else expect(() => measuredEnv(rawYAML)).toThrow("expected canonical JSON");
  }
  expect(() => measuredEnv(canonicalize(legacy)!)).toThrow("canonical JSON");
  for (const text of [
    raw + "---\nother: true\n",
    raw + "memory: 8192\n",
    raw.replace("cpus: 4", "cpus: &cores 4"),
    "base: &base [1]\nalias: *base\n",
    "<<: {cpus: 1}\n",
    "true: value\n",
  ])
    expect(() => strictYAML(text)).toThrow();
});

test("every measured binding must occur exactly once", () => {
  const missing = structuredClone(template);
  missing.containers[0].env.pop();
  const row = JSON.parse(config);
  row.containers[0].env.pop();
  expect(() =>
    sandboxImage(
      [JSON.stringify(missing)],
      encode(canonicalize(row)!),
      expected,
    ),
  ).toThrow("missing measured binding");
  expect(() =>
    measuredEnv(
      config.replace(
        `{"NO_MONITOR":"1"}`,
        `{"NO_MONITOR":"1"},{"NO_MONITOR":"1"}`,
      ),
    ),
  ).toThrow("ambiguous");
  expect(measuredEnv(config).SANDBOX_INSTANCE_ID).toBe(expected.instance_id);
});

test("requires a pinned GPU manifest with the GPU settings", () => {
  const row = JSON.parse(config);
  row.gpus = 1;
  Object.assign(row.containers[0], { gpus: "all", runtime: "nvidia" });
  const image = () =>
    sandboxImage(templates, encode(canonicalize(row)!), expected);
  expect(image).toThrow();
  row["cvm-version"] =
    "0.15.8+gpu@sha256:5f328fdbb69cb1430e15bcc0f4ca11ecffd9afd85301fe27691a147b81511883";
  expect(image()).toBe(expectedImage);
  row["cvm-version"] = "0.15.8+gpu@sha256:" + "0".repeat(64);
  expect(image).toThrow();
});

test("Perimeter verification requires its own image and owner", async () => {
  const digest =
    "2c7a121c06e78a68110a0caf28c3388a1afbcaabb69f1683c769e1d5a5fb6429";
  const monitor = {
    cpus: 2,
    memory: 2048,
    "cvm-version":
      "0.15.8@sha256:d1855b33bd0c386abe61693a579f19ecdbada2f052bfa9ebc0cd116b5005f9f4",
    containers: [
      {
        image: `ghcr.io/tinfoilsh/confidential-agent-monitor@sha256:${digest}`,
        env: [{ MONITOR_OWNER_PUBLIC_KEY: "" }],
      },
    ],
  };
  const trusted = [stringify(monitor)];
  monitor.containers[0].env[0].MONITOR_OWNER_PUBLIC_KEY = expected.owner;
  const read = (owner: string) =>
    monitorDigest(trusted, encode(canonicalize(monitor)!), { owner });
  expect(read(expected.owner)).toBe(digest);
  monitor.cpus = 8;
  monitor.memory = 16384;
  expect(read(expected.owner)).toBe(digest);
  expect(() => read("other")).toThrow("MONITOR_OWNER_PUBLIC_KEY");
  // A release config without the publish workflow's signature is refused,
  // even when the deployment matches it.
  const proof = releaseFetch([], trusted[0]);
  try {
    await expect(
      verifyMonitor(
        rowFor(canonicalize(monitor)!),
        registry,
        expected.owner,
        new AbortController().signal,
      ),
    ).rejects.toThrow("release config was not built by an approved release");
  } finally {
    proof.mockRestore();
  }
  monitor.containers[0].image = expectedImage;
  expect(() => read(expected.owner)).toThrow("unexpected image");
  const deployed = parse(monitorYAML);
  deployed.containers[0].env[0].MONITOR_OWNER_PUBLIC_KEY = expected.owner;
  const row = { ...rowFor(canonicalize(deployed)!), current_tag: "v0.1.95" };
  const served = releaseFetch(
    [monitorImageProof],
    monitorYAML,
    monitorTemplateProof,
  );
  const verify = () =>
    verifyMonitor(row, registry, expected.owner, new AbortController().signal);
  try {
    served.mockImplementationOnce((async () =>
      Response.json({ assets: [] })) as unknown as typeof fetch);
    await expect(verify()).rejects.toThrow("differs from the published");
    expect(await verify()).toEqual({
      url: row.connections.production.url,
      trust: {
        kind: "projectPin",
        project: `acme/test@release@sha256:${row.connections.production.config_digest}`,
        registryIDs: [registry],
      },
    });
  } finally {
    served.mockRestore();
  }
});

test("a failed official build check cannot fall back to custom approval", async () => {
  const row = rowFor(config);
  const proof = releaseFetch([monitorProof, sandboxProof]);
  const signal = new AbortController().signal;
  const verify = () =>
    verifySandbox(row, registry, expected, signal, () => true);
  try {
    await expect(verify()).rejects.toThrow("approved release");
    expect(await verify()).toEqual({
      url: row.connections.production.url,
      trust: {
        kind: "projectPin",
        project: `acme/test@release@sha256:${row.connections.production.config_digest}`,
        registryIDs: [registry],
      },
    });
  } finally {
    proof.mockRestore();
  }
});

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
  const proof = releaseFetch();
  let approvals = 0;
  try {
    await expect(
      verifySandbox(row, "", expected, AbortSignal.abort(), () => {
        approvals++;
        return true;
      }),
    ).rejects.toThrow();
    expect(approvals).toBe(0);
    await expect(verifySandbox(row, "", expected, signal)).rejects.toThrow(
      "approval",
    );
    await expect(
      verifySandbox(row, "", expected, signal, () => false),
    ).rejects.toThrow("approval");
    const target = await verifySandbox(
      row,
      "",
      expected,
      signal,
      (value) => value === image,
    );
    expect(target.trust).toEqual({ kind: "embeddedConfig", bytes });
  } finally {
    proof.mockRestore();
  }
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

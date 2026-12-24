import { expect, test } from "bun:test";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  checkStatement,
  registryTarget,
  sandboxTarget,
  verifyImage,
} from "./index";
import build from "../testdata/browser/monitor-build.json";
import sandboxBuild from "../testdata/release-v0.1.61/image-proof.json";
import templateBuild from "../testdata/release-v0.1.61/template-proof.json";

const registry = "https://registry.tinfoil.sh/scopes/" + "0".repeat(32);
const config = new TextEncoder().encode("name: gpt-oss-120b\n");
const digest = bytesToHex(sha256(config));
const row = {
  domain: "monitor.example",
  connections: {
    production: {
      url: "https://monitor.example",
      config_name: "/acme/monitor/release-1",
      config_digest: digest,
    },
  },
};

test("pins the selected private registry and exact config revision and digest", () => {
  expect(registryTarget(row, config, registry)).toEqual({
    url: row.connections!.production!.url,
    trust: {
      kind: "projectPin",
      project: `acme/monitor@release-1@sha256:${digest}`,
      registryIDs: [registry],
    },
  });
});

test("rejects public and noncanonical registry identities", () => {
  for (const id of [
    "https://registry.tinfoil.sh/scopes/public",
    "",
    registry + "\n",
    registry + "?x=1",
    registry + "#x",
    registry.replace(/0$/, "A"),
    registry.replace(/0$/, "%30"),
  ])
    expect(() => registryTarget(row, config, id)).toThrow(
      "private Registry ID",
    );
});

test("rejects mismatched bytes, references, endpoints, and missing live connections", () => {
  expect(() =>
    registryTarget(row, new TextEncoder().encode("different"), registry),
  ).toThrow("config could not be confirmed");
  const connection = row.connections!.production!;
  for (const patch of [
    { url: "https://other.example" },
    { config_name: "/acme/monitor" },
    { config_name: "/acme/monitor/rev@other" },
    { config_name: "/ACME/monitor/release-1" },
    { config_name: "/acme/monitor/-revision" },
    { config_name: `/acme/${"a".repeat(64)}/rev` },
    { config_digest: "f".repeat(64) },
  ])
    expect(() =>
      registryTarget(
        { ...row, connections: { production: { ...connection, ...patch } } },
        config,
        registry,
      ),
    ).toThrow();
  expect(() =>
    registryTarget({ ...row, connections: undefined }, config, registry),
  ).toThrow("config could not be confirmed");
});

test("only unnamed deployments can use an embedded config", () => {
  const production = {
    url: row.connections.production.url,
    config_digest: digest,
  };
  const local = { ...row, connections: { production } };
  const bytes = config.slice();
  const target = sandboxTarget(local, bytes, "");
  bytes.fill(0);
  expect(target.trust).toEqual({ kind: "embeddedConfig", bytes: config });
  expect(() => sandboxTarget(row, config, "")).toThrow("private Registry ID");
  for (const domain of [
    "",
    "user@example.com",
    "a.example/path",
    "a.example?q=1",
    "a..example",
  ]) {
    const endpoint = { ...production, url: `https://${domain}` };
    expect(() =>
      sandboxTarget(
        { domain, connections: { production: endpoint } },
        config,
        "",
      ),
    ).toThrow();
  }
});

const sandboxDigest =
  "e023c7961fea9ee1d1118008b152dba5b6687ec0a16dc7e6f41ba189bdcef767";

test("a proof must be a bounded, successful response", async () => {
  for (const [response, reason] of [
    [new Response(null, { status: 404 }), "No approved build evidence"],
    [new Response(new Uint8Array((4 << 20) + 1)), "too large"],
  ] as const) {
    await expect(
      verifyImage("sandbox", sandboxDigest, { fetch: async () => response }),
    ).rejects.toThrow(reason);
  }
});

test("requires the same signed sandbox image as Go", async () => {
  const verify = (proof: unknown) =>
    verifyImage("sandbox", sandboxDigest, {
      fetch: async () => Response.json(proof),
    });
  await verify(sandboxBuild);
  await expect(verify(templateBuild)).rejects.toThrow("approved release");
  const corrupt = structuredClone(sandboxBuild);
  corrupt.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionProof.rootHash =
    "AA==";
  await expect(verify(corrupt)).rejects.toThrow("approved release");
  const mixed = structuredClone(sandboxBuild);
  Object.assign(mixed.attestations[0].bundle.verificationMaterial, {
    x509CertificateChain: { certificates: [] },
  });
  await expect(verify(mixed)).rejects.toThrow("approved release");
  await expect(
    verify({
      attestations: [...Array(16).fill(null), ...sandboxBuild.attestations],
    }),
  ).rejects.toThrow("approved release");
});

test("signed subject, workflow, source and run must agree with the certificate", () => {
  const { payload, payloadType } =
    sandboxBuild.attestations[0].bundle.dsseEnvelope;
  const statement = JSON.parse(atob(payload));
  const definition = statement.predicate.buildDefinition;
  const run = statement.predicate.runDetails.metadata.invocationId;
  const commit = definition.resolvedDependencies[0].digest.gitCommit;
  const check = () =>
    checkStatement(payloadType, statement, "sandbox", sandboxDigest, {
      run,
      commit,
    });
  expect(check()).toBe(true);
  for (const [object, field] of [
    [statement, "_type"],
    [statement, "predicateType"],
    [statement.subject[0], "name"],
    [definition, "buildType"],
    [definition.externalParameters.workflow, "ref"],
    [definition.internalParameters.github, "repository_id"],
    [definition.internalParameters.github, "repository_owner_id"],
    [definition.resolvedDependencies[0], "uri"],
    [definition.resolvedDependencies[0].digest, "gitCommit"],
    [statement.predicate.runDetails.metadata, "invocationId"],
  ]) {
    const value = object[field];
    object[field] = "wrong";
    expect(check()).toBe(false);
    object[field] = value;
  }
});

test("requires image provenance for the exact workload and digest", async () => {
  const image =
    "2c7a121c06e78a68110a0caf28c3388a1afbcaabb69f1683c769e1d5a5fb6429";
  const fetchProof = async () => Response.json(build);
  await verifyImage("monitor", image, { fetch: fetchProof });
  await expect(
    verifyImage("monitor", "f".repeat(64), { fetch: fetchProof }),
  ).rejects.toThrow("approved release");
  await expect(
    verifyImage("sandbox", image, { fetch: fetchProof }),
  ).rejects.toThrow("approved release");
  const corrupt = structuredClone(build);
  corrupt.attestations[0]!.bundle.dsseEnvelope.signatures[0]!.sig = "AA==";
  await expect(
    verifyImage("monitor", image, {
      fetch: async () => Response.json(corrupt),
    }),
  ).rejects.toThrow("approved release");
});

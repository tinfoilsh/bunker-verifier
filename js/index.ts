import {
  AllOf,
  Identity,
  OIDCBuildSignerURI,
  OIDCBuildTrigger,
  OIDCRunnerEnvironment,
  OIDCSourceRepositoryIdentifier,
  OIDCSourceRepositoryOwnerIdentifier,
  OIDCSourceRepositoryRef,
  OIDCSourceRepositoryURI,
  SigstoreVerifier,
  type SigstoreBundle,
  type TrustedRoot,
  type VerificationPolicy,
} from "@freedomofpress/sigstore-browser";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import canonicalize from "canonicalize";
import { isAlias, isNode, isScalar, parseDocument, visit } from "yaml";
// Sigstore public-good trusted root, as compiled into tinfoil-js verifier c7f0a57.
import SIGSTORE_ROOT from "../sigstore-root.json";
import { parseReference } from "@tinfoilsh/verifier";
import policy from "../policy.json";

type Container = {
  domain: string;
  config?: string;
  connections?: {
    production?: {
      url: string;
      config_name?: string;
      config_digest: string;
    } | null;
  };
};

const UUID = new RegExp(policy.instancePattern);
const SPKI = "https://tinfoil.sh/key/spki/v1";
const ED25519_SPKI = /^302a300506032b6570032100([0-9a-f]{64})$/;
const X25519_SPKI = /^302a300506032b656e032100([0-9a-f]{64})$/;

type Evidence = {
  cryptoMaterialData(id: string, format: string): string | undefined;
};

// Read the key from the current SDK report after each verification refresh.
function attestedKey(facts: Evidence | undefined, id: string, spki: RegExp) {
  const key = facts?.cryptoMaterialData(id, SPKI)?.match(spki)?.[1];
  if (!key) throw new Error(`The enclave did not attest its ${id} key.`);
  return Uint8Array.from(key.match(/../g)!, (byte) => parseInt(byte, 16));
}

export const attestedSessionKey = (facts: Evidence | undefined) =>
  attestedKey(facts, policy.sessionKey, X25519_SPKI);

export const attestedHostKey = (facts: Evidence | undefined) =>
  attestedKey(facts, policy.hostKey, ED25519_SPKI);

export type Workload = "monitor" | "sandbox";
const REPOS = policy.repositories;
const OIDC_ISSUER = policy.issuer;
const BUILD_REF = policy.imageRef;
const COMMIT = new RegExp(policy.commitPattern);
const DIGEST = /^[0-9a-f]{64}$/;
const MAX_PROOF_BYTES = policy.maxProofBytes;
// One SSH public key line, perhaps with a comment, or the spelling older resources measure.
const OWNER_KEY =
  /^([a-z0-9@.-]+ AAAA[A-Za-z0-9+/]+={0,2}([ \t].*)?|ed25519:[A-Za-z0-9+/]{43}=)$/;
const PRIVATE_REGISTRY =
  /^https:\/\/registry\.tinfoil\.sh\/scopes\/[0-9a-f]{32}$/;
const CONFIG_NAME = /^\/([^/]+)\/([^/]+)\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})$/;
const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_SLUG_LENGTH = 63;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const MAX_HOST_LENGTH = 253;
const SEMVER =
  /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const NUMERIC = /^\d+$/;
// The measured settings the controlplane renders only into a perimeterless sandbox.
const PERIMETERLESS_INBOUND_PORTS = policy.directPorts;
// Perimeterless sandboxes that have not been updated still measure this TLS mode.
const PERIMETERLESS_TLS_MODE = policy.directTLS;
export const OWNER_SOCKET = "/owner/ws";
// CVM builds a sandbox may pin besides a template's own, each checked against
// the template of the build it stands in for.
const SANDBOX_TEMPLATE =
  "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454";
const MONITOR_TEMPLATE =
  "0.15.8@sha256:d1855b33bd0c386abe61693a579f19ecdbada2f052bfa9ebc0cd116b5005f9f4";
const SANDBOX_CVM_BUILDS = new Map<string, string>();
// CVM builds a running Perimeter may still pin, each checked against the template that replaced its own.
const MONITOR_CVM_BUILDS = new Map<string, string>();
for (const [cpu, gpu] of Object.entries(policy.gpuBuilds)) {
  SANDBOX_CVM_BUILDS.set(cpu, SANDBOX_TEMPLATE);
  SANDBOX_CVM_BUILDS.set(gpu, SANDBOX_TEMPLATE);
  MONITOR_CVM_BUILDS.set(cpu, MONITOR_TEMPLATE);
  MONITOR_CVM_BUILDS.set(gpu, MONITOR_TEMPLATE);
}
// Sizes a sandbox chooses for itself; its host bounds them.
const SANDBOX_RESOURCES = policy.resources;
const GPU_CONTAINER = policy.gpuContainer;
// A volume a sandbox may add beside its template's: data only, mounted at /mnt/<name>.
const EXTRA_VOLUME = new RegExp(policy.volumePattern);
// A sandbox image by digest, from a Tinfoil release or its owner's own build.
const SANDBOX_IMAGE = new RegExp(`(${policy.imagePattern})`);
// Toolchain packs a sandbox release may measure, newest first.
const ALLOWED_WRAPS = [
  {
    repo: "nix/sandbox-toolchain@vc0bn5x39xjalz9q0dyrk1s8w1wzqvgv",
    mwp: "ddedddc1aaab545b04586ba48108e6d262e22d6d2006c931a87e9769ca539a7b_96441036800_2ad78ae0-6a47-52ba-a657-4bad159b1ff2",
  },
  {
    repo: "nix/sandbox-toolchain@3ihjxavsi7h20k860bppgczg3ry09fwb",
    mwp: "07ef8039a204ef98bdae69c25fcc26ee100c967e573c0a0c653a1ea83cbc6399_93396746240_443d6531-7126-5e2d-99d6-4757224dca61",
  },
  {
    repo: "nix/sandbox-toolchain@s0v9sdpa9d1ydjkkpm1877h7z7i7wy5s",
    mwp: "0c9f44f757bb7ca8d1750268057219907cfe46459e64a2bf410ef411d7b47154_87658479616_307c8726-fde5-55e1-bb1f-9c7e1b391f9c",
  },
];

export type SandboxMode = "perimeter" | "perimeterless";
export const NO_MONITOR: Readonly<Record<SandboxMode, string>> = Object.freeze({
  perimeter: "",
  perimeterless: policy.directMode,
});

function validateTarget(row: Container, config: Uint8Array) {
  const connection = row.connections?.production;
  if (
    !connection ||
    typeof row.domain !== "string" ||
    row.domain.length > MAX_HOST_LENGTH ||
    !row.domain.split(".").every((label) => HOST_LABEL.test(label)) ||
    connection.url !== `https://${row.domain}` ||
    !config.byteLength ||
    config.byteLength > policy.maxConfigBytes ||
    connection.config_digest !== bytesToHex(sha256(config))
  )
    throw new Error(
      "This deployment's config could not be confirmed. Refresh and try again.",
    );
  return connection;
}

export function registryTarget(
  row: Container,
  config: Uint8Array,
  registry: string,
) {
  if (typeof registry !== "string" || !PRIVATE_REGISTRY.test(registry))
    throw new Error("This account has no valid private Registry ID.");
  const connection = validateTarget(row, config);
  const name = connection.config_name?.match(CONFIG_NAME);
  if (
    !name ||
    !name
      .slice(1, 3)
      .every((slug) => slug.length <= MAX_SLUG_LENGTH && SLUG.test(slug))
  )
    throw new Error(
      "This deployment's config could not be confirmed. Refresh and try again.",
    );
  const reference = `${name[1]}/${name[2]}@${name[3]}@sha256:${connection.config_digest}`;
  parseReference(reference);
  return {
    url: connection.url,
    trust: { kind: "projectPin", project: reference, registryIDs: [registry] },
  } as const;
}

// A sandbox deployed from a config file has no registry name, so its verifier
// pins the config bytes, which sandboxImage has checked against the template.
export function sandboxTarget(
  row: Container,
  config: Uint8Array,
  registry: string,
) {
  const name = row.connections?.production?.config_name;
  if (name !== undefined && name !== "")
    return registryTarget(row, config, registry);
  const { url } = validateTarget(row, config);
  return {
    url,
    trust: { kind: "embeddedConfig", bytes: new Uint8Array(config) },
  } as const;
}

export type RegistryTarget = ReturnType<typeof registryTarget>;

// The returned pin must still be verified against fresh SDK evidence.
export async function verifySandbox(
  row: Container,
  templates: string[],
  registry: string,
  expected: { owner: string; instance_id: string; mode: SandboxMode },
  signal: AbortSignal,
  approveCustom?: (image: string) => boolean,
) {
  signal.throwIfAborted();
  const config = configBytes(row.config);
  const image = sandboxImage(templates, config, expected);
  const target = sandboxTarget(row, config, registry);
  const built = imagePattern("sandbox").exec(image)?.[1];
  if (built) await verifyImage("sandbox", built, { signal });
  else if (approveCustom?.(image) !== true)
    reject("custom image requires owner approval");
  signal.throwIfAborted();
  return target;
}

export async function verifyMonitor(
  row: Container,
  templates: string[],
  registry: string,
  owner: string,
  signal: AbortSignal,
) {
  signal.throwIfAborted();
  const config = configBytes(row.config);
  const digest = monitorDigest(templates, config, { owner });
  const target = registryTarget(row, config, registry);
  await verifyImage("monitor", digest, { signal });
  signal.throwIfAborted();
  return target;
}

const reject = (reason: string): never => {
  throw new Error(`The attested configuration is not approved: ${reason}.`);
};

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function configBytes(text: string | undefined) {
  if (typeof text !== "string" || !text || text.length > policy.maxConfigBytes)
    return reject("invalid configuration length");
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > policy.maxConfigBytes || utf8.decode(bytes) !== text)
    reject("invalid configuration encoding");
  return bytes;
}

// Plain YAML only: no aliases, merge keys, duplicate keys or unresolved tags.
export function strictYAML(text: string): unknown {
  if (!text || text.length > policy.maxConfigBytes)
    return reject("invalid YAML length");
  const doc = parseDocument(text, {
    schema: "core",
    uniqueKeys: true,
    merge: false,
    strict: true,
    prettyErrors: false,
  });
  try {
    if (!doc.errors.length && !doc.warnings.length) {
      let nodes = 0;
      visit(doc, (key, node, path) => {
        if (
          ++nodes > policy.configNodes ||
          path.length > policy.configDepth ||
          isAlias(node) ||
          (isNode(node) && (node.anchor || node.tag)) ||
          (key === "key" &&
            (!isScalar(node) ||
              typeof node.value !== "string" ||
              node.value === "<<"))
        )
          reject("invalid YAML structure");
      });
      return doc.toJS({ maxAliasCount: 0 });
    }
  } catch {}
  return reject("it is not plain YAML");
}

// RFC 8785 form, the one byte form of a config a CVM measures as JSON.
function validateJSON(value: unknown, depth = 0) {
  if (
    depth > policy.configDepth ||
    value === null ||
    (typeof value === "number" && !Number.isSafeInteger(value))
  )
    reject("invalid JSON configuration value");
  if (value && typeof value === "object")
    for (const item of Object.values(value)) validateJSON(item, depth + 1);
}

function compareSemver(a: string, b: string): number {
  const left = SEMVER.exec(a);
  const right = SEMVER.exec(b);
  if (!left || !right) return -1;
  for (let i = 1; i <= 3; i++) {
    const diff = Number(left[i]) - Number(right[i]);
    if (diff !== 0) return diff;
  }
  const preA = left[4];
  const preB = right[4];
  if (!preA && !preB) return 0;
  if (!preA) return 1;
  if (!preB) return -1;
  const partsA = preA.split(".");
  const partsB = preB.split(".");
  for (let i = 0; i < Math.max(partsA.length, partsB.length); i++) {
    const idA = partsA[i];
    const idB = partsB[i];
    if (idA === undefined) return -1;
    if (idB === undefined) return 1;
    if (idA === idB) continue;
    const numA = NUMERIC.test(idA);
    const numB = NUMERIC.test(idB);
    if (numA && numB) return Number(idA) - Number(idB);
    if (numA !== numB) return numA ? -1 : 1;
    return idA < idB ? -1 : 1;
  }
  return 0;
}

function requiresJSON(cvmVersion: unknown): boolean {
  if (typeof cvmVersion !== "string") return false;
  const [version] = cvmVersion.split("@sha256:");
  return compareSemver(version, policy.jsonConfigMinVersion) >= 0;
}

// A config is canonical JSON from tinfoil-config's JSON cut-off on, YAML before
// it. Compiled-in templates are trusted, so their JSON may be formatted.
function readConfig(text: string, canonical = true): unknown {
  if (text.startsWith("\uFEFF") || text.length > policy.maxConfigBytes)
    reject("invalid configuration encoding");
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    const doc = strictYAML(text) as Record<string, unknown> | null;
    if (canonical && requiresJSON(doc?.["cvm-version"]))
      reject("expected canonical JSON for this runtime");
    return doc;
  }
  if (canonical) {
    validateJSON(value);
    if (
      !requiresJSON(
        (value as Record<string, unknown> | null)?.["cvm-version"],
      ) ||
      canonicalize(value) !== text
    )
      reject("it is not canonical JSON");
  }
  return value;
}

function attested(config: Uint8Array) {
  if (!config.length || config.length > policy.maxConfigBytes)
    return reject("invalid configuration length");
  const doc = readConfig(utf8.decode(config));
  if (!doc || typeof doc !== "object" || Array.isArray(doc))
    return reject("expected a configuration object");
  return doc as Record<string, unknown>;
}

// The compiled-in template that pins the same CVM as the attested config, or
// the one an allowed build stands in for.
function pinned(
  templates: string[],
  config: Record<string, unknown>,
  builds: Map<string, string>,
): Record<string, any> {
  const version = config["cvm-version"];
  if (typeof version !== "string" || !version)
    return reject("missing cvm-version");
  const parsed = templates.map(
    (template) => readConfig(template, false) as Record<string, any>,
  );
  const pin = builds.get(version);
  const template =
    parsed.find((item) => item["cvm-version"] === version) ??
    (pin ? parsed.find((item) => item["cvm-version"] === pin) : undefined) ??
    reject("unexpected cvm-version");
  return structuredClone({ ...template, "cvm-version": version });
}

export const imagePattern = (workload: Workload) =>
  new RegExp(
    `^${(policy.imageRegistry + REPOS[workload]).replaceAll(".", "\\.")}@sha256:([0-9a-f]{64})$`,
  );

// Measured env strings from an inventory copy of a config, which only locates
// resources; the attested config is checked against the template separately.
export function measuredEnv(config: string | undefined) {
  const env: Record<string, string> = Object.create(null);
  if (!config) return env;
  const doc = attested(configBytes(config)) as {
    containers?: { env?: Record<string, unknown>[] }[];
  } | null;
  for (const container of doc?.containers ?? [])
    for (const entry of container?.env ?? []) {
      if (typeof entry === "string") continue;
      if (!entry || Array.isArray(entry) || Object.keys(entry).length !== 1)
        return reject("invalid environment mapping");
      const [[name, value]] = Object.entries(entry);
      if (typeof value !== "string" || Object.hasOwn(env, name))
        return reject("ambiguous environment mapping");
      env[name] = value;
    }
  return env;
}

type Substitution = (path: string[], value: unknown) => boolean;

// The complete config equals the template except where a substitution validates.
function match(t: unknown, a: unknown, path: string[], sub: Substitution) {
  if (sub(path, a)) return;
  const at = path.join(".") || "root";
  if (Array.isArray(t)) {
    if (!Array.isArray(a) || a.length !== t.length) reject(`${at} differs`);
    t.forEach((v, i) => match(v, (a as unknown[])[i], [...path, `${i}`], sub));
  } else if (t && typeof t === "object") {
    if (!a || typeof a !== "object" || Array.isArray(a))
      reject(`${at} differs`);
    const keys = Object.keys(t);
    if (
      keys.length !== Object.keys(a as object).length ||
      !keys.every((k) => Object.hasOwn(a as object, k))
    )
      reject(`${at} has different fields`);
    for (const k of keys)
      match(
        (t as Record<string, unknown>)[k],
        (a as Record<string, unknown>)[k],
        [...path, k],
        sub,
      );
  } else if (t !== a) reject(`${at} differs`);
}

const envAt = (path: string[], name: string) =>
  path.length === 5 &&
  path[0] === "containers" &&
  path[2] === "env" &&
  path[4] === name;

// Returns the captured image, whose build or approval must still be verified.
function check(
  image: RegExp,
  template: unknown,
  config: Record<string, unknown>,
  env: Record<string, (value: string) => boolean>,
  allow?: Substitution,
): string {
  let digest: string | undefined;
  const remaining = new Set(Object.keys(env));
  match(template, config, [], (path, value) => {
    if (allow?.(path, value)) return true;
    if (path.length === 3 && path[0] === "containers" && path[2] === "image") {
      const found = typeof value === "string" && image.exec(value)?.[1];
      if (!found || (digest && digest !== found)) reject("unexpected image");
      digest = found as string;
      return true;
    }
    // The guest sizes a volume by its disk; the declared size only provisions it.
    if (path.length === 3 && path[0] === "volumes" && path[2] === "size")
      return typeof value === "string" || reject("unexpected volume size");
    for (const [name, valid] of Object.entries(env))
      if (envAt(path, name)) {
        if (
          !remaining.delete(name) ||
          typeof value !== "string" ||
          !valid(value)
        )
          reject(`${name} differs`);
        return true;
      }
    return false;
  });
  if (remaining.size) reject("missing measured binding");
  return digest ?? reject("no image");
}

function applyGPU(
  expected: Record<string, any>,
  deployment: Record<string, unknown>,
) {
  const { gpus } = deployment;
  if (
    (gpus !== undefined) !==
    Object.values(policy.gpuBuilds).includes(expected["cvm-version"])
  )
    reject("GPU selection does not match the runtime");
  if (gpus !== undefined) {
    expected.gpus = gpus;
    Object.assign(expected.containers[0], GPU_CONTAINER);
  }
}

function allowResourceSize(
  expected: Record<string, any>,
  path: string[],
  value: unknown,
): boolean {
  if (
    !requiresJSON(expected["cvm-version"]) ||
    path.length !== 1 ||
    !SANDBOX_RESOURCES.includes(path[0])
  )
    return false;
  if (!Number.isSafeInteger(value) || (value as number) <= 0)
    reject(`unexpected ${path[0]}`);
  return true;
}

export const monitorDigest = (
  templates: string[],
  config: Uint8Array,
  expect: { owner: string },
) => {
  const deployment = attested(config);
  const expected = pinned(templates, deployment, MONITOR_CVM_BUILDS);
  applyGPU(expected, deployment);
  return check(
    imagePattern("monitor"),
    expected,
    deployment,
    {
      MONITOR_OWNER_PUBLIC_KEY: (v) => OWNER_KEY.test(v) && v === expect.owner,
    },
    (path, value) => allowResourceSize(expected, path, value),
  );
};

export const sandboxImage = (
  templates: string[],
  config: Uint8Array,
  expect: {
    owner: string;
    instance_id: string;
    mode: SandboxMode;
  },
) => {
  const deployment = attested(config);
  const expected = pinned(templates, deployment, SANDBOX_CVM_BUILDS);
  const { volumes } = deployment;
  const names = new Set(expected.volumes.map((v: { name: string }) => v.name));
  applyGPU(expected, deployment);
  for (const volume of Array.isArray(volumes)
    ? volumes.slice(expected.volumes.length)
    : []) {
    const name = volume?.name;
    if (typeof name !== "string" || !EXTRA_VOLUME.test(name) || names.has(name))
      reject("unexpected volume");
    names.add(name);
    expected.volumes.push({ name });
    expected.containers[0].persistent_volumes.push(`${name}:/mnt/${name}`);
  }
  if (expect.mode === "perimeterless") {
    expected["cvm-network"] = { "inbound-ports": PERIMETERLESS_INBOUND_PORTS };
  }
  // Sandbox releases without the owner socket are still running; their shim.paths lacks it.
  const withoutSocket = JSON.stringify(
    expected.shim.paths.filter((path: string) => path !== OWNER_SOCKET),
  );
  return check(
    SANDBOX_IMAGE,
    expected,
    deployment,
    {
      SANDBOX_OWNER_PUBLIC_KEY: (v) => OWNER_KEY.test(v) && v === expect.owner,
      SANDBOX_INSTANCE_ID: (v) => UUID.test(v) && v === expect.instance_id,
      NO_MONITOR: (v) => v === NO_MONITOR[expect.mode],
    },
    (path, value) => {
      if (allowResourceSize(expected, path, value)) return true;
      if (path.length === 2 && path[0] === "models") {
        // The rest of the model is then matched against the pack it names.
        Object.assign(
          expected.models[+path[1]],
          ALLOWED_WRAPS.find(
            (wrap) => wrap.mwp === (value as { mwp?: unknown } | null)?.mwp,
          ) ?? reject("unexpected toolchain pack"),
        );
        return false;
      }
      return expect.mode === "perimeter"
        ? path.join(".") === "shim.paths" &&
            JSON.stringify(value) === withoutSocket
        : path.join(".") === "shim.tls-mode" &&
            value === PERIMETERLESS_TLS_MODE;
    },
  );
};

// Policy for the certificate itself; equal source and signer commits tie the
// build to the main commit it ran from.
type BuildRun = { commit: string; run: string };
const signerOf = (repo: string) =>
  `https://github.com/${repo}/.github/workflows/${policy.imageWorkflow}@${BUILD_REF}`;
const buildPolicy = (
  workload: Workload,
  seen: (run: BuildRun) => void,
): VerificationPolicy => {
  const repo = REPOS[workload];
  const signer = signerOf(repo);
  return new AllOf([
    new Identity({ identity: signer, issuer: OIDC_ISSUER }),
    new OIDCBuildSignerURI(signer),
    new OIDCSourceRepositoryURI(`https://github.com/${repo}`),
    new OIDCSourceRepositoryIdentifier(policy.repositoryIDs[workload]),
    new OIDCSourceRepositoryOwnerIdentifier(policy.organizationID),
    new OIDCSourceRepositoryRef(BUILD_REF),
    new OIDCBuildTrigger(policy.trigger),
    new OIDCRunnerEnvironment(policy.runner),
    {
      verify(cert) {
        const commit = cert.extSourceRepositoryDigest?.sourceRepositoryDigest;
        const run = cert.extRunInvocationURI?.runInvocationURI ?? "";
        if (
          !commit ||
          !COMMIT.test(commit) ||
          commit !== cert.extBuildSignerDigest?.buildSignerDigest ||
          !run.startsWith(`https://github.com/${repo}/actions/runs/`)
        )
          throw new Error("The build certificate does not identify its run.");
        seen({ commit, run });
      },
    },
  ]);
};

// The signed SLSA statement must describe the image and the same workflow,
// commit and run as the verified certificate.
export function checkStatement(
  payloadType: string,
  statement: any,
  workload: Workload,
  digest: string,
  build: BuildRun,
) {
  const repo = REPOS[workload];
  const definition = statement?.predicate?.buildDefinition;
  const workflow = definition?.externalParameters?.workflow;
  const github = definition?.internalParameters?.github;
  const details = statement?.predicate?.runDetails;
  return (
    payloadType === policy.payloadType &&
    statement?._type === policy.statementType &&
    statement.predicateType === policy.predicateType &&
    Array.isArray(statement.subject) &&
    statement.subject.some(
      (s: { name?: string; digest?: { sha256?: string } }) =>
        s?.name === policy.imageRegistry + repo && s.digest?.sha256 === digest,
    ) &&
    definition?.buildType === policy.buildType &&
    workflow?.repository === `https://github.com/${repo}` &&
    workflow.ref === BUILD_REF &&
    workflow.path === `.github/workflows/${policy.imageWorkflow}` &&
    github?.event_name === policy.trigger &&
    github.runner_environment === policy.runner &&
    github.repository_id === policy.repositoryIDs[workload] &&
    github.repository_owner_id === policy.organizationID &&
    Array.isArray(definition.resolvedDependencies) &&
    definition.resolvedDependencies[0]?.uri ===
      `git+https://github.com/${repo}@${BUILD_REF}` &&
    definition.resolvedDependencies?.[0]?.digest?.gitCommit === build.commit &&
    details?.builder?.id === signerOf(repo) &&
    details.metadata?.invocationId === build.run
  );
}

async function bounded(response: Response) {
  const reader = response.body?.getReader();
  const chunks: Uint8Array[] = [];
  for (let length = 0; reader;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > MAX_PROOF_BYTES) {
      await reader.cancel();
      throw new Error("The build evidence is too large.");
    }
    chunks.push(value);
  }
  return utf8.decode(await new Blob(chunks as BlobPart[]).arrayBuffer());
}

// Accepts an image only with Sigstore provenance from the approved release
// workflow, including its transparency-log inclusion proof.
export async function verifyImage(
  workload: Workload,
  digest: string,
  {
    fetch = globalThis.fetch,
    signal,
  }: {
    fetch?: (url: string, options: RequestInit) => Promise<Response>;
    signal?: AbortSignal;
  } = {},
) {
  signal?.throwIfAborted();
  if (
    !Object.hasOwn(REPOS, workload) ||
    typeof digest !== "string" ||
    !DIGEST.test(digest)
  )
    return reject("invalid image identity");
  const repo = REPOS[workload];
  const response = await fetch(
    `https://github-proxy.tinfoil.sh/repos/${repo}/attestations/sha256:${digest}`,
    {
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal,
    },
  );
  if (!response.ok)
    throw new Error(
      `No approved build evidence exists for this ${workload} image.`,
    );
  const listed = JSON.parse(await bounded(response))?.attestations;
  const verifier = new SigstoreVerifier({
    tlogThreshold: 1,
    ctlogThreshold: 1,
  });
  await verifier.loadSigstoreRoot(SIGSTORE_ROOT as TrustedRoot);
  for (const item of Array.isArray(listed)
    ? listed.slice(0, policy.maxBundles)
    : []) {
    signal?.throwIfAborted();
    const bundle = item?.bundle;
    if (
      bundle?.mediaType !== policy.bundleType ||
      !bundle.verificationMaterial?.certificate ||
      bundle.verificationMaterial.x509CertificateChain !== undefined ||
      bundle.verificationMaterial.publicKey !== undefined ||
      bundle.dsseEnvelope?.payloadType !== policy.payloadType
    )
      continue;
    try {
      let build: BuildRun | undefined;
      const { payloadType, payload } = await verifier.verifyDsse(
        bundle as SigstoreBundle,
        buildPolicy(workload, (run) => (build = run)),
      );
      const statement = JSON.parse(utf8.decode(payload));
      if (
        build &&
        checkStatement(payloadType, statement, workload, digest, build)
      ) {
        signal?.throwIfAborted();
        return;
      }
    } catch {
      signal?.throwIfAborted();
    }
  }
  throw new Error(
    `This ${workload} image was not built by an approved release.`,
  );
}

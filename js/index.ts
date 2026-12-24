import {
  AllOf,
  Identity,
  OIDCBuildSignerURI,
  OIDCBuildTrigger,
  OIDCRunnerEnvironment,
  OIDCSourceRepositoryRef,
  OIDCSourceRepositoryURI,
  SigstoreVerifier,
  type SigstoreBundle,
  type TrustedRoot,
  type VerificationPolicy,
} from "@freedomofpress/sigstore-browser";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { parseDocument } from "yaml";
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
      config_name: string;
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
const BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json";
const IN_TOTO = "application/vnd.in-toto+json";
const SLSA_V1 = "https://slsa.dev/provenance/v1";
const MAX_PROOF_BYTES = policy.maxProofBytes;
const MAX_BUNDLES = 16;
// One SSH public key line, perhaps with a comment, or the spelling older resources measure.
const OWNER_KEY =
  /^([a-z0-9@.-]+ AAAA[A-Za-z0-9+/]+={0,2}([ \t].*)?|ed25519:[A-Za-z0-9+/]{43}=)$/;
const PRIVATE_REGISTRY =
  /^https:\/\/registry\.tinfoil\.sh\/scopes\/[0-9a-f]{32}$/;
const CONFIG_NAME = /^\/([^/]+\/[^/]+)\/([^/]+)$/;
// The measured settings the controlplane renders only into a perimeterless sandbox.
const PERIMETERLESS_INBOUND_PORTS = policy.directPorts;
// Perimeterless sandboxes that have not been updated still measure this TLS mode.
const PERIMETERLESS_TLS_MODE = policy.directTLS;
export const OWNER_SOCKET = "/owner/ws";
// CVM builds a sandbox may pin besides a template's own, each checked against
// the template of the build it stands in for.
const SANDBOX_CVM_BUILDS = new Map([
  [
    "0.15.10+gpu@sha256:4b6b1a48e8e73df360118e160909fc6388cbba2da6fc70e34af73aa0bf814bfb",
    "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
  ],
  [
    "0.15.10@sha256:ececdb1489253d0142cc7719f6efa7d5498df10c25dc829f526e2fb409bf410a",
    "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
  ],
  [
    "0.15.8+gpu@sha256:5f328fdbb69cb1430e15bcc0f4ca11ecffd9afd85301fe27691a147b81511883",
    "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
  ],
  [
    "0.15.8@sha256:d1855b33bd0c386abe61693a579f19ecdbada2f052bfa9ebc0cd116b5005f9f4",
    "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
  ],
  [
    "0.15.5-rc.3+gpu@sha256:430c9e9bdcb9e9a8d5559127c4e23b2b9f0c9569f8bba9b61a9ae6dc141e0d35",
    "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
  ],
]);
// CVM builds a running Perimeter may still pin, each checked against the template that replaced its own.
const MONITOR_CVM_BUILDS = new Map([
  [
    "0.15.5-rc.3@sha256:2aec25a363b4eedc87d0d813d4cdf63885d2efbe13cbef87499afe2ab4d09454",
    "0.15.8@sha256:d1855b33bd0c386abe61693a579f19ecdbada2f052bfa9ebc0cd116b5005f9f4",
  ],
]);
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
export const NO_MONITOR: Record<SandboxMode, string> = {
  perimeter: "",
  perimeterless: policy.directMode,
};

export function registryTarget(
  row: Container,
  config: Uint8Array,
  registry: string,
) {
  if (!PRIVATE_REGISTRY.test(registry))
    throw new Error("This account has no valid private Registry ID.");
  const connection = row.connections?.production;
  const name = connection?.config_name?.match(CONFIG_NAME);
  if (
    !name ||
    connection?.url !== `https://${row.domain}` ||
    connection.config_digest !== bytesToHex(sha256(config))
  )
    throw new Error(
      "This deployment's config could not be confirmed. Refresh and try again.",
    );
  const reference = `${name[1]}@${name[2]}@sha256:${connection.config_digest}`;
  parseReference(reference);
  return { url: connection.url, reference, registry };
}

// A sandbox deployed from a config file has no registry name, so its verifier
// pins the config bytes, which sandboxImage has checked against the template.
export function sandboxTarget(
  row: Container,
  config: Uint8Array,
  registry: string,
) {
  const connection = row.connections?.production;
  if (
    connection?.config_name ||
    connection?.url !== `https://${row.domain}` ||
    connection.config_digest !== bytesToHex(sha256(config))
  ) {
    const { reference } = registryTarget(row, config, registry);
    return { reference, verifier: { configRegistryIDs: [registry] } };
  }
  return {
    reference: "",
    verifier: { embeddedReferences: { config: { bytes: config } } },
  };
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
  const config = new TextEncoder().encode(row.config ?? "");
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
  const config = new TextEncoder().encode(row.config ?? "");
  const digest = monitorDigest(templates, config, { owner });
  const target = registryTarget(row, config, registry);
  await verifyImage("monitor", digest, { signal });
  signal.throwIfAborted();
  return target;
}

const reject = (reason: string): never => {
  throw new Error(`The attested configuration is not approved: ${reason}.`);
};

// Plain YAML only: no aliases, merge keys, duplicate keys or unresolved tags.
export function strictYAML(text: string): unknown {
  const doc = parseDocument(text, {
    schema: "core",
    uniqueKeys: true,
    merge: false,
    strict: true,
    prettyErrors: false,
  });
  try {
    if (!doc.errors.length && !doc.warnings.length)
      return doc.toJS({ maxAliasCount: 0 });
  } catch {}
  return reject("it is not plain YAML");
}

// RFC 8785 form, the one byte form of a config a CVM measures as JSON.
const canonicalJSON = (value: unknown): string =>
  Array.isArray(value)
    ? `[${value.map(canonicalJSON).join(",")}]`
    : value && typeof value === "object"
      ? `{${Object.keys(value)
          .sort()
          .map(
            (name) =>
              `${JSON.stringify(name)}:${canonicalJSON((value as Record<string, unknown>)[name])}`,
          )
          .join(",")}}`
      : JSON.stringify(value);

// A config is canonical JSON from tinfoil-config's JSON cut-off on, YAML before
// it. Compiled-in templates are trusted, so their JSON may be formatted.
function readConfig(text: string, canonical = true): unknown {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return strictYAML(text);
  }
  if (canonical && canonicalJSON(value) !== text)
    reject("it is not canonical JSON");
  return value;
}

const attested = (config: Uint8Array) =>
  readConfig(
    new TextDecoder("utf-8", { fatal: true }).decode(config),
  ) as Record<string, unknown> | null;

// The compiled-in template that pins the same CVM as the attested config, or
// the one an allowed build stands in for.
function pinned(
  templates: string[],
  config: Uint8Array,
  builds = new Map<unknown, string>(),
): Record<string, any> {
  const version = attested(config)?.["cvm-version"];
  const pin = builds.get(version) ?? version;
  const template =
    templates
      .map((template) => readConfig(template, false) as Record<string, any>)
      .find((template) => template["cvm-version"] === pin) ??
    reject("unexpected cvm-version");
  return { ...template, "cvm-version": version };
}

export const imagePattern = (workload: Workload) =>
  new RegExp(
    `^${(policy.imageRegistry + REPOS[workload]).replaceAll(".", "\\.")}@sha256:([0-9a-f]{64})$`,
  );

// Measured env strings from an inventory copy of a config, which only locates
// resources; the attested config is checked against the template separately.
export function measuredEnv(config: string | undefined) {
  const env: Record<string, string> = {};
  const doc = readConfig(config ?? "") as {
    containers?: { env?: Record<string, unknown>[] }[];
  } | null;
  for (const container of doc?.containers ?? [])
    for (const entry of container?.env ?? [])
      for (const [name, value] of Object.entries(entry ?? {}))
        if (typeof value === "string") env[name] = value;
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
    const keys = Object.keys(t).sort();
    if (
      keys.join("\0") !==
      Object.keys(a as object)
        .sort()
        .join("\0")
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
  config: Uint8Array,
  env: Record<string, (value: string) => boolean>,
  allow?: Substitution,
): string {
  let digest: string | undefined;
  match(
    template,
    readConfig(new TextDecoder("utf-8", { fatal: true }).decode(config)),
    [],
    (path, value) => {
      if (allow?.(path, value)) return true;
      if (
        path.length === 3 &&
        path[0] === "containers" &&
        path[2] === "image"
      ) {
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
          if (typeof value !== "string" || !valid(value))
            reject(`${name} differs`);
          return true;
        }
      return false;
    },
  );
  return digest ?? reject("no image");
}

export const monitorDigest = (
  templates: string[],
  config: Uint8Array,
  expect: { owner: string },
) =>
  check(
    imagePattern("monitor"),
    pinned(templates, config, MONITOR_CVM_BUILDS),
    config,
    {
      MONITOR_OWNER_PUBLIC_KEY: (v) => OWNER_KEY.test(v) && v === expect.owner,
    },
  );

export const sandboxImage = (
  templates: string[],
  config: Uint8Array,
  expect: {
    owner: string;
    instance_id: string;
    mode: SandboxMode;
  },
) => {
  const expected = pinned(templates, config, SANDBOX_CVM_BUILDS);
  const { gpus, volumes } = attested(config) ?? {};
  if (gpus !== undefined) {
    expected.gpus = gpus;
    Object.assign(expected.containers[0], GPU_CONTAINER);
  }
  for (const volume of Array.isArray(volumes)
    ? volumes.slice(expected.volumes.length)
    : []) {
    const name = volume?.name;
    if (
      typeof name !== "string" ||
      !EXTRA_VOLUME.test(name) ||
      expected.volumes.some((v: { name: string }) => v.name === name)
    )
      reject("unexpected volume");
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
    config,
    {
      SANDBOX_OWNER_PUBLIC_KEY: (v) => OWNER_KEY.test(v) && v === expect.owner,
      SANDBOX_INSTANCE_ID: (v) => UUID.test(v) && v === expect.instance_id,
      NO_MONITOR: (v) => v === NO_MONITOR[expect.mode],
    },
    (path, value) => {
      if (path.length === 1 && SANDBOX_RESOURCES.includes(path[0])) {
        if (!Number.isSafeInteger(value) || (value as number) <= 0)
          reject(`unexpected ${path[0]}`);
        return true;
      }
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
  repo: string,
  seen: (run: BuildRun) => void,
): VerificationPolicy => {
  const signer = signerOf(repo);
  return new AllOf([
    new Identity({ identity: signer, issuer: OIDC_ISSUER }),
    new OIDCBuildSignerURI(signer),
    new OIDCSourceRepositoryURI(`https://github.com/${repo}`),
    new OIDCSourceRepositoryRef(BUILD_REF),
    new OIDCBuildTrigger("workflow_dispatch"),
    new OIDCRunnerEnvironment(policy.runner),
    {
      verify(cert) {
        const commit = cert.extSourceRepositoryDigest?.sourceRepositoryDigest;
        const run = cert.extRunInvocationURI?.runInvocationURI ?? "";
        if (
          !commit ||
          !/^[0-9a-f]{40}$/.test(commit) ||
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
    payloadType === IN_TOTO &&
    statement.predicateType === SLSA_V1 &&
    statement.subject?.some(
      (s: { name?: string; digest?: { sha256?: string } }) =>
        s.name === policy.imageRegistry + repo && s.digest?.sha256 === digest,
    ) &&
    workflow?.repository === `https://github.com/${repo}` &&
    workflow.ref === BUILD_REF &&
    workflow.path === `.github/workflows/${policy.imageWorkflow}` &&
    github?.event_name === "workflow_dispatch" &&
    github.runner_environment === policy.runner &&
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
  return new TextDecoder().decode(
    await new Blob(chunks as BlobPart[]).arrayBuffer(),
  );
}

// Accepts an image only with Sigstore provenance from the approved release
// workflow, including its transparency-log inclusion proof.
export async function verifyImage(
  workload: Workload,
  digest: string,
  {
    fetch = globalThis.fetch,
    root = SIGSTORE_ROOT as TrustedRoot,
    signal,
  }: {
    fetch?: (url: string, options: RequestInit) => Promise<Response>;
    root?: TrustedRoot;
    signal?: AbortSignal;
  } = {},
) {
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
  await verifier.loadSigstoreRoot(root);
  for (const { bundle } of Array.isArray(listed)
    ? listed.slice(0, MAX_BUNDLES)
    : []) {
    try {
      if (bundle?.mediaType !== BUNDLE_V03) continue;
      let build: BuildRun | undefined;
      const { payloadType, payload } = await verifier.verifyDsse(
        bundle as SigstoreBundle,
        buildPolicy(repo, (run) => (build = run)),
      );
      const statement = JSON.parse(new TextDecoder().decode(payload));
      if (
        build &&
        checkStatement(payloadType, statement, workload, digest, build)
      )
        return;
    } catch {}
  }
  throw new Error(
    `This ${workload} image was not built by an approved release.`,
  );
}

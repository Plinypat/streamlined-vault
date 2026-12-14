// Synthetic, in-memory demonstration. Nothing here is uploaded to cloud storage.
const uid = () => crypto.randomUUID(),
  now = () => new Date().toISOString();
const seedFiles = [
  ["CT study — SAMPLE-001.zip", "Imaging", 842_000_000],
  ["Panoramic scan — SAMPLE-002.dcm", "Imaging", 128_000_000],
  ["Practice handbook.pdf", "Documents", 2_400_000],
  ["Referral packet — SAMPLE.pdf", "Documents", 8_700_000],
  ["Equipment inventory.xlsx", "Operations", 450_000],
];
const tenants = [
  { id: "northside", name: "Northside Medical", quota: 4e12, status: "active" },
  { id: "oakvalley", name: "Oak Valley Dental", quota: 4e12, status: "active" },
  { id: "lakeside", name: "Lakeside Imaging", quota: 4e12, status: "active" },
];
tenants.forEach((t) => {
  t.storage = {
    kind: "dedicated",
    status: "ready",
    bucket: "sv-preview-" + t.id,
    region: "Preview only",
    mode: "create",
  };
});
tenants.forEach((t) => (t.kind = "client"));
const files = tenants.flatMap((t) =>
  seedFiles.map(([name, folder, size], i) => ({
    id: uid(),
    tenant: t.id,
    name,
    folder,
    size,
    status: "ready",
    created: new Date(Date.now() - (i + 1) * 3600000).toISOString(),
    sample: true,
  })),
);
const events = [],
  devices = tenants.flatMap((t) => [
    {
      id: uid(),
      tenant: t.id,
      label: "Imaging workstation",
      enrolled: true,
      policy: {
        folder: "Imaging",
        schedule: { kind: "interval", minutes: 15 },
      },
      paused: false,
      revoked: false,
      last_seen: now(),
      status: "idle",
      last_success: new Date(Date.now() - 900000).toISOString(),
      created: now(),
    },
  ]),
  tokens = [],
  members = tenants.map((t) => ({
    tenant: t.id,
    email: "client@example.test",
    role: "admin",
  })),
  blobs = new Map(),
  uploads = new Map();
let user,
  defaultPlan = {
    published: false,
    downloadLimitBytes: null,
    downloadMode: "notice",
    downloadOverageCentsPerGB: null,
    storageUpgradeCentsPerTB: null,
    additionalServices: "Additional services by agreement.",
  },
  inventory = { status: "not_scanned", snapshot: null };
const plans = new Map(),
  traffic = new Map();
const meter = (id) => {
  if (!traffic.has(id))
    traffic.set(id, {
      period: now().slice(0, 7),
      uploadedBytes: 0,
      downloadedBytes: 0,
      reservedDownloadBytes: 0,
      trackingSince: now(),
    });
  return traffic.get(id);
};
const policyFor = (t) =>
  t.kind === "internal" ? { published: false } : plans.get(t.id) || defaultPlan;
const planFor = (t) => ({
  storageLimitBytes: t.quota,
  maxFileBytes: 50 * 1024 ** 3,
  meter: meter(t.id),
  policy: policyFor(t).published ? policyFor(t) : { published: false },
  billingAutomatic: false,
});
const event = (t, action, resource = "") =>
  events.unshift({
    id: uid(),
    tenant: t,
    actor: user?.email || "demo",
    action,
    resource,
    created: now(),
  });
tenants.forEach((t) => {
  event(t.id, "Sample files added");
  event(t.id, "Workspace configured");
});
const used = (t) =>
  files
    .filter(
      (f) =>
        f.tenant === t && ["ready", "trash", "uploading"].includes(f.status),
    )
    .reduce((a, f) => a + f.size, 0);
export async function request(path, method = "GET", b = {}) {
  if (path === "/auth/demo") {
    user = {
      email: b.role === "msp" ? "admin@example.test" : "client@example.test",
      name: b.role === "msp" ? "MSP Administrator" : "Practice Administrator",
      msp: b.role === "msp",
      csrf: "demo",
    };
    return user;
  }
  if (path === "/api/logout") {
    user = null;
    return { ok: true };
  }
  if (path === "/api/me") {
    if (!user) throw Error("Please sign in");
    return {
      ...user,
      ...(user.msp
        ? { storageCapabilities: { create: true, connect: true } }
        : {}),
      tenants: tenants
        .filter(
          (t) =>
            t.kind !== "internal" || (user.msp && t.owner_email === user.email),
        )
        .map((t) => ({
          ...t,
          plan: planFor(t),
          storage: user.msp
            ? t.storage
            : { kind: t.storage.kind, status: t.storage.status },
          used: used(t.id),
          role: "admin",
        })),
    };
  }
  if (path.startsWith("/api/msp/")) {
    if (!user?.msp) throw Error("Access denied");
    if (path === "/api/msp/settings")
      return {
        email: user.email,
        internalWorkspace: tenants.find(
          (t) => t.kind === "internal" && t.owner_email === user.email,
        ),
        policy: defaultPlan,
        storageCapabilities: { create: true, connect: true },
      };
    if (path === "/api/msp/plan") {
      defaultPlan = { ...b };
      return defaultPlan;
    }
    if (path === "/api/msp/inventory") {
      inventory = {
        status: "complete",
        snapshot: {
          bytes: files
            .filter((f) => ["ready", "trash"].includes(f.status))
            .reduce((n, f) => n + f.size, 0),
          versions: files.length,
          buckets: tenants.map((t) => ({
            id: t.id,
            name: t.storage.bucket,
            bytes: used(t.id),
            versions: files.filter((f) => f.tenant === t.id).length,
          })),
          capturedAt: now(),
          synthetic: true,
        },
      };
      return inventory;
    }
    if (path === "/api/msp/overview") {
      const rows = tenants.map((t) => ({
          ...t,
          used: used(t.id),
          fileCount: files.filter((f) => f.tenant === t.id).length,
          deviceCount: devices.filter((d) => d.tenant === t.id).length,
          meter: meter(t.id),
        })),
        clients = rows.filter((t) => t.kind !== "internal");
      return {
        clients,
        internal: rows.filter(
          (t) => t.kind === "internal" && t.owner_email === user.email,
        ),
        totals: {
          clients: clients.length,
          used: clients.reduce((n, t) => n + t.used, 0),
          quota: clients.reduce((n, t) => n + t.quota, 0),
          files: files.length,
          uploadedBytes: 0,
          downloadedBytes: clients.reduce(
            (n, t) => n + t.meter.downloadedBytes,
            0,
          ),
        },
        provider: inventory,
        period: now().slice(0, 7),
        trackingSince: now(),
      };
    }
  }
  if (path === "/api/tenants") {
    if (!user?.msp) throw Error("Access denied");
    if (b.kind === "internal") {
      const own = tenants.find(
        (t) => t.kind === "internal" && t.owner_email === user.email,
      );
      if (own) return own;
    }
    const tid = uid(),
      t = {
        id: tid,
        name: b.name,
        kind: b.kind || "client",
        owner_email: b.kind === "internal" ? user.email : null,
        quota: 4e12,
        status: "active",
        storage: {
          kind: "dedicated",
          status: "ready",
          bucket: b.storage?.bucket || "sv-preview-" + tid.slice(0, 8),
          region: "Preview only",
          mode: b.storage?.mode || "create",
        },
      };
    tenants.push(t);
    event(t.id, "Workspace created");
    return t;
  }
  const m = /^\/api\/tenants\/([^/]+)(.*)$/.exec(path);
  if (!m) throw Error("Preview route unavailable");
  const t = m[1],
    suffix = m[2],
    workspace = tenants.find((x) => x.id === t);
  if (
    workspace?.kind === "internal" &&
    (!user?.msp || workspace.owner_email !== user.email)
  )
    throw Error("Access denied");
  if (suffix === "/quota" && method === "PATCH") {
    if (!user?.msp || !workspace) throw Error("Access denied");
    if (!Number.isSafeInteger(b.storageLimitBytes) || b.storageLimitBytes <= 0 || b.storageLimitBytes > 1e15) throw Error("Enter a valid storage capacity");
    if (b.storageLimitBytes < used(t)) throw Error("Storage allowance cannot be below current usage");
    workspace.quota = b.storageLimitBytes;
    event(t, "Workspace storage allowance changed");
    return {storageLimitBytes: workspace.quota, used: used(t)};
  }
  if (suffix === "/plan") {
    if (method === "PATCH") {
      if (!user.msp || workspace.kind === "internal")
        throw Error("Access denied");
      plans.set(t, { ...b });
    }
    return {
      ...planFor(workspace),
      ...(user.msp ? { draft: policyFor(workspace) } : {}),
    };
  }
  if (suffix === "/storage" && method === "POST") {
    if (!user.msp) throw Error("Access denied");
    workspace.storage = {
      kind: "dedicated",
      status: "ready",
      mode: b.storage.mode,
      bucket: b.storage.bucket || "sv-preview-" + t.slice(0, 8),
      region: "Preview only",
    };
    return workspace.storage;
  }
  if (suffix.startsWith("/files?") || suffix === "/files")
    return {
      files: files
        .filter(
          (f) =>
            f.tenant === t &&
            f.status === (suffix.includes("trash=true") ? "trash" : "ready"),
        )
        .map((f) => ({ ...f })),
      used: used(t),
      quota: 4e12,
    };
  if (suffix === "/audit") return events.filter((e) => e.tenant === t);
  if (suffix === "/notices") return [];
  if (suffix === "/uploader-release") return {configured:true,version:"0.3.1",sha256:"0".repeat(64),bytes:25*1024*1024,pilot:true,signed:false};
  if (suffix === "/uploader-release/download") return {demo:true};
  if (suffix === "/members/invitation" && method === "POST") {
    const member = members.find(m => m.tenant === t && m.email === b.email);
    if (!member) throw Error("Assign the user first");
    member.invitation = {status:"accepted",kind:"enrollment",lastSent:new Date().toISOString(),retryAfter:60000};
    return {ok:true,status:"accepted",kind:"enrollment"};
  }
  if (suffix === "/members") {
    if (method === "POST") {
      const old = members.find((m) => m.tenant === t && m.email === b.email);
      if (old) old.role = b.role;
      else members.push({ tenant: t, ...b });
      event(t, "Member access assigned");
    }
    if (method === "DELETE") {
      const i = members.findIndex((m) => m.tenant === t && m.email === b.email);
      if (i >= 0) members.splice(i, 1);
      event(t, "Member access removed");
    }
    return members.filter((m) => m.tenant === t);
  }
  if (suffix === "/devices") {
    if (method === "POST") {
      const device = {
        id: uid(),
        tenant: t,
        label: b.label,
        enrolled: false,
        policy: { folder: b.folder, schedule: b.schedule },
        paused: false,
        revoked: false,
        last_seen: null,
        status: "pending",
        last_success: null,
        created: now(),
      };
      devices.unshift(device);
      event(t, "Demo uploader enrollment created", device.id);
      return {
        id: device.id,
        code: "PREVIEW-ONLY-NOT-A-VALID-ENROLLMENT",
        expires: Date.now() + 900000,
      };
    }
    return devices.filter((d) => d.tenant === t).map((d) => ({ ...d }));
  }
  if (suffix.startsWith("/devices/")) {
    const d = devices.find((d) => d.id === suffix.split("/")[2]);
    if (suffix.endsWith("/runs")) return [];
    if (suffix.endsWith("/enrollment"))
      return {
        code: "PREVIEW-ONLY-NOT-A-VALID-ENROLLMENT",
        expires: Date.now() + 900000,
      };
    if (suffix.endsWith("/run")) {
      event(t, "Demo uploader run requested", d.id);
      return { ok: true };
    }
    if (method === "DELETE") d.revoked = true;
    if (b.policy) d.policy = b.policy;
    if (b.paused !== undefined) d.paused = b.paused;
    event(t, "Demo uploader settings changed", d.id);
    return { ok: true };
  }
  if (suffix === "/tokens") {
    if (method === "POST") {
      const token = {
        id: uid(),
        tenant: t,
        ...b,
        expires: Date.now() + b.days * 86400000,
        revoked: 0,
      };
      tokens.push(token);
      event(t, "Demo automation credential created", token.id);
      return { ...token, token: "PREVIEW-ONLY-NOT-A-VALID-CREDENTIAL" };
    }
    return tokens.filter((k) => k.tenant === t);
  }
  if (suffix.startsWith("/tokens/")) {
    const k = tokens.find((k) => k.id === suffix.split("/")[2]);
    k.revoked = 1;
    event(t, "Demo credential revoked", k.id);
    return { ok: true };
  }
  if (suffix === "/uploads") {
    if (used(t) + b.size > workspace.quota) throw Error("Storage allowance exceeded");
    if (b.size > 100 * 1024 * 1024)
      throw Error("Browser preview is limited to 100 MB per synthetic file");
    const f = {
      id: uid(),
      tenant: t,
      ...b,
      status: "uploading",
      created: now(),
    };
    files.unshift(f);
    uploads.set(f.id, { parts: new Map() });
    event(t, "Demo upload started", f.id);
    return { id: f.id, partSize: 16 * 1024 * 1024 };
  }
  if (suffix.startsWith("/uploads/")) {
    const fid = suffix.split("/")[2],
      u = uploads.get(fid),
      f = files.find((f) => f.id === fid);
    if (method === "PUT") {
      meter(t).uploadedBytes += b.size || b.length || 0;
      u.parts.set(Number(suffix.split("/")[4]), b);
      return { ok: true };
    }
    if (method === "DELETE") {
      files.splice(files.indexOf(f), 1);
      uploads.delete(fid);
      return { ok: true };
    }
    if (suffix.endsWith("/complete")) {
      blobs.set(
        fid,
        new Blob(
          [...u.parts.entries()].sort((a, b) => a[0] - b[0]).map((v) => v[1]),
        ),
      );
      f.status = "ready";
      event(t, "Demo upload completed", fid);
      uploads.delete(fid);
      return f;
    }
    return {
      id: fid,
      partSize: 16 * 1024 * 1024,
      parts: [...u.parts.keys()].map((number) => ({ number })),
    };
  }
  if (suffix.startsWith("/files/")) {
    const f = files.find((f) => f.id === suffix.split("/")[2]);
    if (method === "DELETE") {
      f.status = "trash";
      event(t, "File moved to trash", f.id);
    }
    if (method === "PATCH") {
      f.name = b.name;
      event(t, "File renamed", f.id);
    }
    if (method === "POST") {
      f.status = "ready";
      event(t, "File restored", f.id);
    }
    return { ok: true };
  }
  throw Error("This action needs a connected server");
}
export function download(id) {
  const f = files.find((f) => f.id === id);
  event(f.tenant, "Demo download requested", f.id);
  return {
    blob:
      blobs.get(id) ||
      new Blob(
        [
          `Streamlined Vault — synthetic preview\nCollection: ${f.name}\nThis text is a sample, not an actual imaging study.\n`,
        ],
        { type: "text/plain" },
      ),
    name: blobs.has(id) ? f.name : "sample-readme.txt",
  };
}

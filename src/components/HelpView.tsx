import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { ChevronRight, ExternalLink, HelpCircle, Search } from "lucide-react";
import { Collapse } from "../motion";
import { isTauriRuntime } from "../api";

export type HelpSectionId =
  | "getting-started"
  | "verdicts"
  | "buttons"
  | "sentry"
  | "scheduling-reports"
  | "admin"
  | "updates"
  | "false-flags"
  | "privacy";

/** Small "?" button that opens the Help page at one section. */
export function HelpLink({ section, onOpenHelp, label }: { section: HelpSectionId; onOpenHelp?: (s: HelpSectionId) => void; label: string }) {
  if (!onOpenHelp) return null;
  return (
    <button
      type="button"
      className="help-link"
      title={label}
      aria-label={label}
      onClick={(e) => {
        e.stopPropagation();
        onOpenHelp(section);
      }}
    >
      <HelpCircle size={14} />
    </button>
  );
}

const ISSUES_URL = "https://github.com/aprilsmeeow/vigil/issues";

interface HelpSection {
  id: HelpSectionId;
  title: string;
  keywords: string;
  body: ReactNode;
}

const SECTIONS: HelpSection[] = [
  {
    id: "getting-started",
    title: "Getting started",
    keywords: "quick full custom scan dashboard memory driver audit run scan free quiet background",
    body: (
      <>
        <p>
          Vigil is a free, lightweight Windows 11 security scanner. It stays quiet, has no subscription, and is
          cheat-aware: it tells apart cheats that look clean from cheat loaders that are actually harmful. Nothing
          updates in the background, and nothing is ever deleted automatically.
        </p>
        <ul>
          <li><strong>Quick</strong> checks Downloads, Desktop, Temp, %AppData%, %LocalAppData%, startup items and running processes.</li>
          <li><strong>Full</strong> covers all fixed drives, including Program Files and other partitions. It skips Windows system stores such as WinSxS, Vigil's own folders, and media and game asset files.</li>
          <li><strong>Custom</strong> scans one folder you choose.</li>
          <li>Full and Custom scans can also run a <strong>Memory Scan</strong> and a <strong>Driver Audit</strong>. Both are on by default and can be switched off on the Dashboard.</li>
        </ul>
        <p>Pick a mode on the Dashboard and click <strong>Run Scan</strong>. Past scans are listed below it; click one to see its detections in Threats.</p>
      </>
    ),
  },
  {
    id: "verdicts",
    title: "Verdicts, severity and confidence",
    keywords: "cheat looks clean packed suspicious harmful severity low medium high critical confidence score verdict badge",
    body: (
      <>
        <p>Every detection gets a verdict badge. Here's what each one means and what to do:</p>
        <ul>
          <li><strong>Cheat, looks clean</strong>: a cheat or cheat loader with no harmful traits found. If you trust it, click <strong>Mark safe</strong>. If you don't, quarantine it.</li>
          <li><strong>Packed (no harmful traits)</strong>: the file is compressed or protected by a packer, which hides what's inside. Many cheats are packed on purpose, so this alone doesn't mean it's bad. Inspect it, and mark it safe if you know where it came from.</li>
          <li><strong>Suspicious</strong>: something unusual worth a look, such as odd persistence, or a file you marked safe that has changed since. Inspect it before deciding.</li>
          <li><strong>Harmful</strong>: confirmed or strongly indicated harmful behavior, such as a stealer, remote access trojan, miner or malware. Quarantine it, or delete it permanently if you're sure.</li>
        </ul>
        <p>
          Next to the verdict, the <strong>severity</strong> badge shows Low, Medium, High or Critical, plus a score out of 100.
          Severity combines the signature, behavior and location; expand the reasoning on the card to see why.
          The <strong>classification</strong> badge (Malicious, Cheat Loader, or Obfuscated / Packed) shows a confidence percentage for that classification.
        </p>
      </>
    ),
  },
  {
    id: "buttons",
    title: "What each button does",
    keywords: "inspect mark safe stop quarantine delete permanently vault restore reboot locked family actions legend",
    body: (
      <ul>
        <li><strong>Inspect</strong> opens the details for a detection: the resources it accesses, and an optional on-demand hash reputation check.</li>
        <li><strong>Mark safe</strong> stops flagging this file at this location and has Sentry watch it. Vigil alerts you if the file changes or behaves suspiciously. Manage these files under Sentry &gt; Marked safe. The button then reads <strong>Safe · Watching</strong>.</li>
        <li><strong>Stop &amp; Quarantine</strong> closes the running program first, then moves the file to the Quarantine Vault.</li>
        <li><strong>Quarantine</strong> moves the file to Vigil's vault. It can be restored anytime. A detection inside an archive moves the whole archive.</li>
        <li><strong>Delete permanently</strong> erases the file for good after one confirmation. It can't be undone, and Vigil never does this on its own. If Windows has the file locked, Vigil can have Windows delete it on the next restart, which needs admin rights. It's blocked for Windows system files, kernel drivers, anti-cheat files, game executables and Vigil's own files.</li>
        <li><strong>Quarantine Vault</strong> (the second tab on Threats) lists quarantined files. <strong>Restore</strong> puts a file back at its original path after checking its SHA-256, and <strong>Restore family</strong> restores files that were quarantined together. You can also delete vault items permanently from there.</li>
      </ul>
    ),
  },
  {
    id: "sentry",
    title: "Sentry",
    keywords: "sentry watch on off pause marked safe change alerts toasts tray downloads behavior guard everything admin",
    body: (
      <ul>
        <li>Sentry is optional, quiet background monitoring of files you marked safe and of Downloads. You can add more folders under <strong>Sentry Folders</strong>. It observes and alerts; it never blocks.</li>
        <li>It's off by default. When it's on, the Sentry tab is dark green; when it's off, dark red. You can <strong>Pause</strong> and <strong>Resume</strong> it. When on, Vigil stays in the system tray, and closing the window frees its memory.</li>
        <li><strong>Marked safe</strong> lists every file you marked safe. Expand a file to edit the folders it may use or relearn them. <strong>Remove</strong> stops watching it and shows it in scans again.</li>
        <li>Every scan re-checks safe files. If one changed since it was marked safe, it's flagged as <strong>Suspicious (safe file changed since baseline)</strong> with a <strong>Previously marked safe</strong> badge. Reading a file changes its Last Access Time, so that alone is not treated as a change. <strong>Keep Safe (Update Baseline)</strong> accepts the current file and clears that finding from saved scans. If it fails, the error is shown.</li>
        <li><strong>Behavior Monitoring</strong> watches safe files for access outside their allowed areas or to private data. It needs admin rights. The response is alert only by default; auto-quarantine is opt-in. <strong>Guard Everything</strong> is an optional layer that watches any program.</li>
        <li>Toasts are silent and have no sound. By default they only appear for High and Critical findings, and you can change that minimum. Clean files never generate alerts.</li>
      </ul>
    ),
  },
  {
    id: "scheduling-reports",
    title: "Scheduling & Reports",
    keywords: "schedule daily weekly monthly due task scheduler reports export html pdf",
    body: (
      <ul>
        <li><strong>Scheduling</strong> plans daily, weekly or monthly Quick, Full or Custom scans. There's no background service: by default Vigil checks for due schedules when you open it and asks before running one. An opt-in toggle registers a visible Windows Task Scheduler entry.</li>
        <li><strong>Reports</strong> exports any past scan as an HTML or PDF report, including detections, severity reasoning, signatures and startup audit findings.</li>
      </ul>
    ),
  },
  {
    id: "admin",
    title: "Admin mode (always run as admin)",
    keywords: "admin uac protected copy program files refresh needs refresh update uninstall task scheduler",
    body: (
      <ul>
        <li><strong>Always run as admin (no prompt)</strong> in Settings opens Vigil with admin rights without asking each time. Turning it on asks for one Windows approval.</li>
        <li>Vigil keeps a protected copy in Program Files (the "Vigil Elevated" folder) and starts that copy through a Windows Task Scheduler task, so other programs can't swap in a different file.</li>
        <li>After an update, the protected copy can be older than the new version. The status then shows <strong>Needs refresh</strong>, and Vigil asks whether to refresh it. Refreshing needs one Windows approval. Until then Vigil opens without admin rights.</li>
        <li>Turn admin mode off before uninstalling Vigil, so the task and the protected copy are removed.</li>
      </ul>
    ),
  },
  {
    id: "updates",
    title: "Updates",
    keywords: "update check for updates github sha-256 checksum verify installer download",
    body: (
      <ul>
        <li>Vigil only checks for updates when you click <strong>Check for updates</strong> in Settings. Nothing updates in the background.</li>
        <li>If a newer release exists, the notice lists what changed in it. <strong>Update now</strong> downloads the installer and checks it against the release's SHA-256 checksum before running it. If the checksum doesn't match, or the release has none, Vigil won't install it.</li>
        <li>The installer updates Vigil in place and keeps your settings, scan history and Quarantine Vault. The downloaded installer is deleted the next time Vigil opens.</li>
      </ul>
    ),
  },
  {
    id: "false-flags",
    title: "False flags",
    keywords: "false flag false positive report github issues packed cheats themida vmprotect mark safe",
    body: (
      <ul>
        <li>If Vigil flags something you trust, click <strong>Mark safe</strong>. It won't be flagged at that location again, and Sentry watches it for changes.</li>
        <li>
          Please report false flags on GitHub:{" "}
          <a className="help-ext" href={ISSUES_URL} target="_blank" rel="noreferrer" onClick={openIssues}>
            github.com/aprilsmeeow/vigil/issues <ExternalLink size={11} />
          </a>
          . Include the file name and what Vigil showed.
        </li>
        <li>Packed cheats show as <strong>Packed (no harmful traits)</strong> because packers such as Themida or VMProtect hide a file's contents, which Vigil can't fully inspect. Packing is common for cheats and game mods, so it's shown for your information rather than as a threat.</li>
        <li><strong>Vigil was closed unexpectedly last session</strong> means the previous session ended without a normal quit. Windows shutdown, restart, logoff and power-off are not treated as unexpected. A process that ends Vigil while Windows keeps running still shows this note.</li>
        <li><strong>Hidden process suspected</strong> compares two Windows process lists. Short-lived programs, including helpers Vigil starts itself, can disappear between the two lists. Vigil checks again and only reports a process that is still running and still missing.</li>
        <li>The <strong>Windows Security note</strong> about Defender real-time protection stays hidden after you dismiss it, including after restarts and updates.</li>
      </ul>
    ),
  },
  {
    id: "privacy",
    title: "Privacy and what Vigil doesn't do",
    keywords: "privacy kernel driver service network interception telemetry github offline virustotal malwarebazaar loldrivers api keys",
    body: (
      <ul>
        <li>No kernel driver and no Windows background service.</li>
        <li>No network interception, and no install or download blocking.</li>
        <li>No telemetry. Vigil doesn't send usage data anywhere.</li>
        <li>Scans work offline and use the bundled rules, hash list and driver list.</li>
        <li>Vigil only goes online when you click something:
          <ul>
            <li><strong>Check for updates</strong> and <strong>Update now</strong> contact GitHub.</li>
            <li><strong>Update Hash List</strong> downloads a public malware hash list from GitHub, plus recent MalwareBazaar hashes if you added a MalwareBazaar key.</li>
            <li><strong>Update LOLDrivers List</strong> downloads the driver list from loldrivers.io.</li>
            <li><strong>Check Hash Reputation</strong> in Inspect sends only the file's SHA-256 to VirusTotal and MalwareBazaar, and only for services whose key you added in Settings &gt; API Keys. It never uploads files.</li>
          </ul>
        </li>
        <li>Nothing is deleted automatically.</li>
      </ul>
    ),
  },
];

function openIssues(e: MouseEvent<HTMLAnchorElement>) {
  if (!isTauriRuntime()) return;
  // The desktop webview doesn't open new windows; hand the link to the default browser instead.
  e.preventDefault();
  void import("@tauri-apps/api/core").then(({ invoke }) => invoke("open_issues_page")).catch(() => {});
}

function textOf(node: ReactNode): string {
  if (node === null || node === undefined || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join(" ");
  if (typeof node === "object" && "props" in node) return textOf((node as { props: { children?: ReactNode } }).props.children);
  return "";
}

export function HelpView({ target, targetNonce }: { target: HelpSectionId | null; targetNonce: number }) {
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<Record<string, boolean>>({ "getting-started": true });
  const [highlight, setHighlight] = useState<HelpSectionId | null>(null);
  const refs = useRef<Record<string, HTMLElement | null>>({});

  useEffect(() => {
    if (!target) return;
    setQuery("");
    setOpen((o) => ({ ...o, [target]: true }));
    setHighlight(target);
    const t1 = window.setTimeout(() => refs.current[target]?.scrollIntoView({ behavior: "smooth", block: "start" }), 60);
    const t2 = window.setTimeout(() => setHighlight(null), 1600);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
    };
  }, [target, targetNonce]);

  const q = query.trim().toLowerCase();
  const words = q.split(/\s+/).filter(Boolean);
  const visible = useMemo(
    () =>
      SECTIONS.filter((s) => {
        if (words.length === 0) return true;
        const hay = (s.title + " " + s.keywords + " " + textOf(s.body)).toLowerCase();
        return words.every((w) => hay.includes(w));
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [q],
  );

  return (
    <div className="view-stack help-view">
      <div className="view-header">
        <div>
          <h1 className="view-title">Help</h1>
          <p className="view-subtitle">Short answers about scans, verdicts, buttons, Sentry and settings.</p>
        </div>
      </div>

      <label className="help-search">
        <Search size={15} aria-hidden="true" />
        <input
          type="search"
          placeholder="Search help…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Search help"
        />
      </label>

      {visible.length === 0 && <div className="card empty-state">No help topics match "{query.trim()}".</div>}

      <div className="help-list">
        {visible.map((s) => {
          const isOpen = words.length > 0 || !!open[s.id];
          return (
            <section
              key={s.id}
              id={"help-" + s.id}
              ref={(el) => {
                refs.current[s.id] = el;
              }}
              className={"card help-section" + (highlight === s.id ? " help-highlight" : "")}
            >
              <button
                className="help-section-head"
                aria-expanded={isOpen}
                onClick={() => setOpen((o) => ({ ...o, [s.id]: !isOpen }))}
              >
                <ChevronRight size={15} className={isOpen ? "chev chev-open" : "chev"} aria-hidden="true" />
                <span>{s.title}</span>
              </button>
              <Collapse open={isOpen}>
                <div className="help-section-body">{s.body}</div>
              </Collapse>
            </section>
          );
        })}
      </div>
    </div>
  );
}

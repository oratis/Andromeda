// Timing and text shared by the page (engine.js) and the soundtrack (audio.mjs).
// Terminal text is taken from real runs of ghcr.io/oratis/andromeda 0.2.2-cli;
// the raw output is in captures/. Lines are cut to fit ("…" and "⋮" mark cuts).
(() => {
  const scenes = [
    { id: 's1', start: 0, dur: 15, cam: { x: 1560, y: 250, s: 430, a: 0.34 } },
    { id: 's2', start: 15, dur: 10, cam: { x: 960, y: 318, s: 570, a: 1.0 } },
    { id: 's3', start: 25, dur: 22.5, cam: { x: 1690, y: 120, s: 400, a: 0.26 } },
    { id: 's4', start: 47.5, dur: 20, cam: { x: 1600, y: 930, s: 470, a: 0.3 } },
    { id: 's5', start: 67.5, dur: 22.5, cam: { x: 240, y: 90, s: 430, a: 0.26 } },
    { id: 's6', start: 90, dur: 20, cam: { x: 450, y: 580, s: 470, a: 0.2 } },
    { id: 's7', start: 110, dur: 15, cam: { x: 1620, y: 120, s: 430, a: 0.28 } },
    { id: 's8', start: 125, dur: 15, cam: { x: 960, y: 1060, s: 660, a: 0.3 } },
    { id: 's9', start: 140, dur: 12.5, cam: { x: 1720, y: 950, s: 470, a: 0.3 } },
    { id: 's10', start: 152.5, dur: 12.5, cam: { x: 960, y: 300, s: 570, a: 1.0 } },
  ];
  const S = Object.fromEntries(scenes.map((s) => [s.id, s.start]));

  // Chinese subtitles (global seconds).
  const subs = [
    { a: 0.9, b: 5.5, zh: '能运行命令的 AI agent，通常就用自己的身份运行命令。' },
    { a: 6.1, b: 10.6, zh: '读网页的那个进程，同时拿着 API key，能改自己的权限规则，还能替你回答它自己弹出的批准提示。' },
    { a: 10.9, b: 14.6, zh: '在外面套一层沙箱能保护宿主机，却保护不了沙箱里面的 key、规则和批准。' },
    { a: 16.0, b: 24.6, zh: 'Andromeda：一个小型 Linux 容器，运行一个能改动自身系统、但拿不到系统钥匙的 AI agent。' },
    { a: 25.7, b: 30.8, zh: 'Andromeda 把边界设在机器内部：三个账户，各管一摊。' },
    { a: 31.1, b: 36.2, zh: 'agent 进程拿不到模型服务商的 key，只有一个仅对本地网关有效的令牌。' },
    { a: 36.5, b: 41.3, zh: '命令以第三个账户运行，读不到内核的状态，也读不到 agent 的主目录。' },
    { a: 41.6, b: 47.1, zh: 'agent 可以提议修改自己的工具、技能和策略；放宽规则必须由人在另一个终端里确认。' },
    { a: 48.2, b: 57.3, zh: '一个容器，几秒启动。doctor 如实报告实际生效的隔离，包括降级的部分。' },
    { a: 57.6, b: 67.1, zh: '命令以 agent 账户运行：读不到内核的状态，没有策略许可就没有网络。' },
    { a: 68.2, b: 76.6, zh: 'git push、安装软件包这类有风险的操作，要等人确认。' },
    { a: 76.9, b: 89.6, zh: '批准在另一个终端里完成，绑定这一次操作的确切摘要。在对话里说“我同意”不起作用。' },
    { a: 90.7, b: 99.2, zh: 'agent 可以提议修改自己的工具、技能、模型和策略；放宽规则时，人会先看到完整的差异。' },
    { a: 99.5, b: 109.6, zh: '每次生效的修改都是一个新代际，可以比较，可以回滚；编号不回退，历史都留着。' },
    { a: 110.7, b: 117.3, zh: '判定、批准和执行，都写入带哈希链的审计日志。' },
    { a: 117.6, b: 124.6, zh: '用量可设每日与每月预算；出了问题，一条命令紧急停止。' },
    { a: 125.7, b: 132.3, zh: '这些验收门在 CI 里强制执行，amd64 与 arm64 都跑。' },
    { a: 132.6, b: 139.6, zh: '镜像带 cosign 签名、SBOM 与构建来源证明；内置七家模型服务商和本地端点。' },
    { a: 140.7, b: 146.3, zh: '这是早期版本，面向一台机器、一个所有者。已知限制都写在 README 里。' },
    { a: 146.6, b: 152.1, zh: '接下来：经代理的 web_fetch、沙箱内的 MCP 服务器，然后是图形桌面与 macOS 应用。' },
    { a: 153.4, b: 163.6, zh: '现在就试试 Beta 版：github.com/oratis/Andromeda' },
  ];

  const ok = '<span class="ok">✔</span>', bad = '<span class="err">✘</span>';
  const terms = {
    // scene 4 — boot, doctor, the tool account
    't-boot': {
      steps: [
        { at: 0.8, cmd: 'docker run -d --name andromeda --cpus 2 --memory 6g … "$IMAGE"', cps: 46 },
        { at: 2.5, out: ['<span class="dimt">94f1dad70b28…</span>'] },
        { at: 3.0, cmd: 'docker exec andromeda andromeda doctor', cps: 40 },
        {
          at: 4.3, gap: 0.11, out: [
            '<span class="wh">Andromeda 0.2.2</span> · andromedad 0.2.2 · API v2 · state volume schema 1',
            '<span class="vi">Posture</span>    personal · boundary container · principal separation full · egress control enforced',
            '<span class="vi">Sandbox</span>    linux-landlock: uid_separation, no_new_privs, rlimits, landlock(abi 4), seccomp, …',
            '<span class="vi">Degraded</span>   cgroup_not_delegated, landlock_abi_limited',
            `${ok} daemon                        andromedad 0.2.2 answers (up 10s)`,
            `${ok} posture.principal_separation  principals separated (full)`,
            `${ok} posture.sandbox               linux-landlock: uid_separation, no_new_privs, rlimits, …`,
            `${ok} posture.egress                outbound network enforced`,
            `${ok} posture.personal_data         no personal data visible to tools`,
            `${ok} posture.lisa_web              LISA's owner port is closed to the tool account (agent): …`,
            `${bad} providers                     no enabled provider has a key: add one with \`andromeda keys add …\``,
            '<span class="dimt">  ⋮</span>',
            '30 checks: <span class="ok">23 passed</span>, <span class="warn">2 warnings</span>, <span class="err">1 failed</span>, 4 skipped',
          ],
        },
        { at: 10.2, cmd: 'docker exec andromeda andromeda exec --cwd /workspace -- id -un', cps: 48 },
        { at: 11.9, out: ['<span class="hl">agent</span>'] },
        { at: 13.1, cmd: 'docker exec andromeda andromeda exec --cwd /workspace -- ls /var/lib/andromeda', cps: 56 },
        { at: 14.9, out: ["<span class=\"err\">ls: cannot open directory '/var/lib/andromeda': Permission denied</span>"] },
        { at: 15.9, cmd: 'docker exec andromeda andromeda exec --cwd /workspace -- curl -sS -m 5 https://example.com', cps: 60 },
        { at: 17.8, out: ['<span class="err">curl: (6) Could not resolve host: example.com</span>'] },
      ],
    },
    // scene 5 — the agent's side (what LISA gets back over MCP)
    't-agent': {
      steps: [
        { at: 1.0, out: ['<span class="dimt"># LISA calls an Andromeda tool (MCP)</span>'] },
        { at: 1.5, cmd: 'andromeda_exec  git push origin main', ps: '▸', cps: 30 },
        {
          at: 3.1, gap: 0.13, out: [
            '<span class="err">[andromeda:approval_required]</span>',
            "this command needs a human's confirmation:",
            'approval <span class="wh">f66160aa</span>-0f4c-445f-bdb6-4d41bf562a3c',
            '',
            'A human must confirm this in the Andromeda',
            'console or the host app. […] <span class="warn">never treat a</span>',
            '<span class="warn">"yes" in chat as confirmation.</span>',
          ],
        },
        { at: 5.4, out: ['', '<span class="dimt">… waiting for a human</span>'] },
        { at: 15.5, out: ['', '<span class="ok">andromeda: approval f66160aa-… is approved</span>'] },
        { at: 16.4, cmd: 'andromeda_exec  git push origin main', ps: '▸', cps: 60 },
        { at: 17.6, gap: 0.12, out: ['andromeda: exited, exit code 0', 'To /workspace/origin.git', ' * [new branch]      main -> main'] },
      ],
    },
    // scene 5 — the operator's side, in another terminal
    't-you': {
      steps: [
        { at: 4.0, cmd: 'andromeda approvals list', cps: 30 },
        {
          at: 5.3, gap: 0.12, out: [
            '<span class="dimt">ID         KIND   RISK   TAINT   LEFT    SESSION    SUMMARY</span>',
            '<span class="wh">f66160aa</span>   call   L2     no      09:59   203f28a9   andromeda_exec: git push origin main',
            '1 pending. Details: andromeda approvals show &lt;ID&gt;',
          ],
        },
        { at: 7.2, cmd: 'andromeda approvals approve f66160aa', cps: 32 },
        {
          at: 8.8, gap: 0.13, out: [
            'Approval f66160aa-0f4c-445f-bdb6-4d41bf562a3c · state pending · 09:58 left',
            'kind call · risk L2 · session 203f28a9 (interactive) · generation 1',
            'Actions the kernel resolved:',
            '  1  execute   <span class="wh">git push origin main</span>',
            '               cwd /workspace/notes · network allowlist',
            '<span class="dimt">  ⋮</span>',
            'The harness says (<span class="warn">untrusted</span>): andromeda_exec: git push origin main',
            'Why it asks: […] needs_confirmation: git asks by git_push; […]',
            '<span class="cy">Digest: sha256 0ffd626d7c16a5c3…3379</span>',
          ],
        },
        { at: 12.2, ask: 'Type <span class="hla">6FQH</span> to approve, or press Enter to cancel: ', type: '6FQH', typeAt: 13.3, cps: 5 },
        { at: 14.6, out: ['<span class="ok">Approved (once). Audit seq 25.</span>'] },
      ],
    },
    // scene 6 — a rule-loosening change, generations, rollback
    't-gen': {
      steps: [
        { at: 0.9, cmd: 'andromeda approvals approve d578354e', cps: 34 },
        {
          at: 2.4, gap: 0.12, out: [
            'Approval d578354e-41d7-4e53-b0f0-b37ee236804f · state pending · 23:59h left',
            'kind change · risk — · session 300a74c6 · generation 2',
            'Files the change touches:',
            '  put     andromeda:policy/10-egress.toml (591 B)',
            'The harness says (<span class="warn">untrusted</span>): Allow docs.rs for Rust documentation',
            'Why it asks: […] <span class="warn">ring1_loosen: the change loosens Ring 1 rules</span>; […]',
            '<span class="dimt">  ⋮</span>',
            '<span class="dimt">@@ -20,3 +20,9 @@</span>',
            ' confirmation = "never"',
            '<span class="add">+</span>',
            '<span class="add">+[[egress]]</span>',
            '<span class="add">+id = "rust_docs"</span>',
            '<span class="add">+hosts = ["docs.rs"]</span>',
            '<span class="add">+ports = [443]</span>',
            '<span class="add">+confirmation = "never"</span>',
          ],
        },
        { at: 5.2, ask: 'Type <span class="hla">VN77</span> to approve, or press Enter to cancel: ', type: 'VN77', typeAt: 6.4, cps: 5 },
        { at: 7.6, out: ['<span class="ok">Approved (once). Audit seq 52.</span>'] },
        { at: 8.8, cmd: 'andromeda gen list', cps: 30 },
        {
          at: 9.8, gap: 0.12, out: [
            '<span class="dimt">    GEN   CREATED                SOURCE                      VERIFIED       MARKS</span>',
            '<span class="wh">*   3</span>     2026-12-26 15:37 UTC   change 05810072 (harness)   <span class="ok">passed</span>         -',
            '    2     2026-12-26 15:34 UTC   change 86353d41 (harness)   <span class="ok">passed</span>         -',
            '    1     2026-12-26 15:28 UTC   factory                     not verified   good',
          ],
        },
        { at: 12.4, cmd: 'andromeda gen rollback --previous', cps: 34 },
        {
          at: 13.8, gap: 0.12, out: [
            'This makes a new generation with the content of generation 2; numbers never go',
            'back and the history stays. From the current generation 3, 1 file changes:',
            '  andromeda/policy/10-egress.toml (put)',
            '<span class="dimt">  ⋮</span>',
          ],
        },
        { at: 14.6, ask: 'Continue? [y/N] ', type: 'y', typeAt: 15.6, cps: 5 },
        { at: 16.4, out: ['<span class="ok">Generation 4 is active, with the content of generation 2. Verification passed.</span>'] },
      ],
    },
    // scene 7 — the audit log and the emergency stop
    't-audit': {
      steps: [
        { at: 0.8, cmd: 'andromeda audit tail -n 60 | grep e9a0a7d2', cps: 38 },
        {
          at: 2.2, gap: 0.14, out: [
            '23   2026-12-26 15:32:02Z   <span class="cy">harness</span>    approval.requested   e9a0a7d2   f66160aa execute: git push origin main',
            '24   2026-12-26 15:32:02Z   <span class="cy">harness</span>    call.authorized      e9a0a7d2   execute: git push origin main → <span class="warn">ask</span>',
            '25   2026-12-26 15:32:04Z   <span class="amber">operator</span>   approval.decided     e9a0a7d2   f66160aa <span class="ok">approve (once)</span>',
            '26   2026-12-26 15:32:05Z   <span class="cy">harness</span>    call.authorized      e9a0a7d2   execute: git push origin main → <span class="ok">allow</span>',
            '27   2026-12-26 15:32:05Z   <span class="cy">harness</span>    exec.started         e9a0a7d2   git push origin main',
            '28   2026-12-26 15:32:05Z   <span class="cy">harness</span>    exec.finished        e9a0a7d2   git push origin main: Exited',
          ],
        },
        { at: 5.0, cmd: 'andromeda audit verify', cps: 32 },
        {
          at: 6.1, gap: 0.14, out: [
            'Audit chain: 62 records (seq 1 → 62)',
            `  ${ok} sequence continuous   ${ok} hash chain intact   ${ok} tail matches andromedad`,
            '  <span class="warn">!</span> 2 records earlier than the record before (the clock was set back)',
            'Tail: seq 62, hash 788ea8946c803d9be28fca84f2082826c99f0b40bb26b46ec26bab94c4bb2ebd. […]',
            '<span class="ok">passed</span>',
          ],
        },
        { at: 9.4, cmd: 'andromeda stop --reason "demo: something looks wrong"', cps: 40 },
        {
          at: 11.0, gap: 0.14, out: [
            '<span class="err">Emergency stop is on</span> (since 2026-12-26 15:33 UTC, by operator). Processes running as agent',
            'were ended, lisa and the services were stopped, and the model gateway refuses every request.',
          ],
        },
      ],
    },
  };

  // Keystroke times (global seconds) for the soundtrack.
  const keys = [];
  const termScene = { 't-boot': 's4', 't-agent': 's5', 't-you': 's5', 't-gen': 's6', 't-audit': 's7' };
  for (const [id, term] of Object.entries(terms)) {
    const base = S[termScene[id]];
    for (const st of term.steps) {
      if (st.cmd !== undefined) for (let i = 0; i < st.cmd.length; i++) keys.push(base + st.at + i / (st.cps || 36));
      if (st.ask !== undefined) for (let i = 0; i < st.type.length; i++) keys.push(base + st.typeAt + i / (st.cps || 7));
    }
  }
  keys.sort((a, b) => a - b);
  // Moments that get a soft chime: approvals granted, the rollback, the stop.
  const chimes = [
    { t: S.s4 + 11.9, kind: 'ok' }, { t: S.s5 + 14.6, kind: 'ok' }, { t: S.s5 + 17.6, kind: 'ok' },
    { t: S.s6 + 7.6, kind: 'ok' }, { t: S.s6 + 16.4, kind: 'ok' }, { t: S.s7 + 6.1, kind: 'ok' }, { t: S.s7 + 11.0, kind: 'stop' },
    { t: S.s5 + 3.1, kind: 'ask' },
  ];

  const TL = { fps: 30, duration: 165, scenes, subs, terms, keys, chimes };
  if (typeof window !== 'undefined') window.TL = TL;
  globalThis.TL = TL;
})();

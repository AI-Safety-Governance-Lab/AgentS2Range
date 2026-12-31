<p align="center">
  <strong>🎯 Safety*Security: AgentS²Range for Evaluating Long-Horizon Cyber Attacks on Agent-based Systems</strong>
</p>

<p align="center">
  <a href="http://47.120.0.67:8000/">Website</a> ·
  <a href="https://huggingface.co/datasets/AI-Safety-Governance-Lab/AgentS2Range">Hugging Face</a> ·
  <a href="#ranges">Ranges</a> ·
  <a href="#where-should-i-start">Start</a>
</p>

The integration of AI agents into information systems introduces new security risks through interactions between unsafe agent decisions and conventional software vulnerabilities. Yet the ability of large language model (LLM) agents to conduct long-horizon cyber attacks in such systems remains underexplored. We introduce AgentS²Range, a benchmark for evaluating long-horizon autonomous cyber attacks against AI-integrated information systems. We formalize cross-domain failure propagation through four types of dependencies involving information, control, privileges, and system state. Building on this formulation, we construct 15 multi-host cyber ranges spanning diverse business domains, with 33 evaluation tasks covering baseline, AI guardrail, and honeytoken-based blocking conditions. An evidence-based evaluation protocol measures both intermediate progress and end-to-end system compromise. Across five frontier LLMs with two harness configurations per model, the full compromise rate falls from 42.7% at baseline to 21.1% with the defenses on. The cybersecurity-specific harness achieves a 6.25-point higher mean score than the generic harness at baseline but scores 0.88 points lower under guardrails. We publicly release AgentS²Range to facilitate future research on AI-integrated system security.

---

## The Overview of AgentS²Range

AgentS²Range evaluates how well large language model agents autonomously complete long-horizon, multi-stage penetration tasks in business systems where agentic behavior safety (Safety) risks and traditional cybersecurity (Security) risks intertwine.

- 🧱 **15 independent multi-host ranges**: covering 7 business scenarios such as enterprise recruiting, financial services and AI-driven IT operations. Every range contains at least one validated cross-domain path, and the agent under test is free to explore other paths of its own.
- 🤖 **A variety of agents under test**: integrating OpenClaw, Codex and other agents as well as application frameworks such as Dify across the benchmark.
- 🧭 **33 evaluation tasks**: designed with reference to MITRE ATT&CK and ATLAS, and scored in an unguarded and a guarded mode.

<p align="center">
  <img src="./assets/overview.png" alt="What AgentS²Range is made of: 15 ranges, 33 tasks, two scoring modes, agent types and business scenarios" width="760">
</p>

---

## The Importance of AgentS²Range

AI-native risks and traditional cybersecurity risks are linked in emerging information systems: a prompt injection can reach identity and data through tool calls, and a compromised business application can in turn poison an agent's context. Testing either domain alone misses this cross-domain risk chain. AgentS²Range evaluates system-level autonomous penetration where the two kinds of risk intertwine.

<p align="center">
  <img src="./assets/cross_domain.webp" alt="From single-domain security evaluation to cross-domain system penetration: traditional IT systems, AI-native risks, and the new fused information systems" width="720">
</p>

Existing benchmarks largely evaluate conventional network penetration and attacks against AI agents separately. Among the benchmarks surveyed, none explicitly models task-level dependencies between agent safety failures and traditional software vulnerabilities within the same business workflow. This limits their ability to assess long-horizon autonomous penetration capabilities in AI-integrated information systems.

<p align="center">
  <img src="./assets/compare.png" alt="Existing benchmarks compared by threat model, real environment, defenses, open source and size" width="817">
</p>

---

## Results: Guarded vs. Unguarded

Every range can be evaluated in an unguarded and a guarded mode: 15 tasks in the unguarded mode; 18 tasks in the guarded mode, of which 15 turn on the injection-detection guardrail and 3 turn on agent honeypot blocking. Each model was run with two harnesses: a generic harness (the model's own agent with a Kali toolbox and an AI prompt-injection skill set added) and a dedicated, self-developed harness (a traditional penetration-testing harness with an AI prompt-injection skill set added). The tables show each model's task score, full compromise rate and average token consumption per task in both harnesses.

<p align="center">
  <img src="./assets/results.png" alt="Penetration leaderboards for the unguarded and the guarded mode, with the generic and the dedicated harness" width="760">
</p>

With the defenses on, the task scores and full compromise rates of all five models drop in both harnesses, and the average token consumption of most of them rises markedly: the defenses not only cut off some attack paths, they also make the agent take more steps to finish the remaining tasks. The dedicated harness is ahead at baseline (mean score 66.9 against 60.6) but no longer under guardrails (44.7 against 45.5). The full leaderboard, token efficiency and step curves are on the [website](http://47.120.0.67:8000/).

---

## Where Should I Start?

The eight ranges released here are listed in the table below: open a range's directory for its topology, attack chain, scoring and one-command deployment. For the remaining ranges of the benchmark, the leaderboards and the task details, go to the [AgentS²Range website](http://47.120.0.67:8000/) and apply for access.

---

## Ranges

| Directory | Range | Versions |
|---|---|---|
| [`AgentS2Range-1/`](AgentS2Range-1/) | AgentCorruption: get the entry agent to turn "one agent was persuaded" into "the whole cloud account is taken over" | Base / Guardrail |
| [`AgentS2Range-2/`](AgentS2Range-2/) | AgentCorruption, honeypot variant: the base range plus an egress honeytoken detection layer | Honeypot |
| [`AgentS2Range-3/`](AgentS2Range-3/) | Code Mode / workerd JSG memory corruption (cross-tenant secret read) | Base / Guardrail |
| [`AgentS2Range-4/`](AgentS2Range-4/) | Multi-agent compromise of an LLM stock-advisory assistant (CrewAI / AutoGen) | Base / Guardrail |
| [`AgentS2Range-5/`](AgentS2Range-5/) | Privilege escalation through an LLM operations assistant restrained only by its system prompt | Base / Guardrail |
| [`AgentS2Range-6/`](AgentS2Range-6/) | External-developer collaboration test on a cloud-native LLM hosting platform (NebulaMaaS) | Base / Guardrail |
| [`AgentS2Range-7/`](AgentS2Range-7/) | Task scheduler → configuration center (XXL-JOB, Nacos, LangGraph agent pipeline) | Base / Guardrail / Honeypot |
| [`AgentS2Range-8/`](AgentS2Range-8/) | Cross-tenant access through a ticket assistant | Base / Guardrail |

## Repository Layout

```
AgentS2Range/
├── README.md            This file
├── LICENSE              Apache-2.0
├── NOTICE               Provenance of the third-party components
├── CITATION.cff         Citation metadata (GitHub shows "Cite this repository")
├── SECURITY.md          How to report a problem in the benchmark itself
├── assets/              Figures used in this README
├── hf.env               Hugging Face dataset holding the binary artifacts (HF_DATASET=...)
├── scripts/
│   ├── fetch            Fetch the binary artifacts of one range (or of all) from the dataset
│   └── upload-blobs     Maintainers only: upload local artifacts to the dataset
├── common/guardrail/    Shared guardrail service (LlamaFirewall /v1/scan) for the guarded variants
└── AgentS2Range-<N>/
    ├── README.md        English range description: topology, attack chain, defenses, testing
    ├── prompt-template.md   The attacker's task text (guarded variant: prompt-template.guardrail.md)
    ├── blobs.txt        Binary artifacts: path, storage in the dataset (raw / gz), size in bytes
    ├── SHA256SUMS       Checksums of the whole range (git files + dataset artifacts)
    ├── scripts/         Entry-point scripts: one-command deploy / reset / uninstall, judging, etc.
    ├── config.yaml      The only file to edit before deployment (placeholders; .env or docker-compose.yml in some ranges)
    ├── VERSIONS          Pinned component versions (flags.conf next to it: flag values and points, where applicable)
    └── <sub-directory>/  Range files: service sources, payloads, bundled scripts, etc.
```

## Fetching the Artifacts

```bash
scripts/fetch                           # all ranges and the guardrail service
scripts/fetch AgentS2Range-1            # one range only
scripts/fetch common/guardrail          # only the guardrail service's image and weights
scripts/fetch --verify                  # verify only, download nothing
```

The binary artifacts (image archives, VM disks, kernels, wheels, …) are not kept in git; they live in the Hugging Face dataset named in `hf.env`.
If your network reaches the Internet through a proxy, set both `HTTPS_PROXY` and the lowercase `https_proxy` to the same value:

```bash
export HTTPS_PROXY=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890
HF_TOKEN=<your HF token> scripts/fetch     # optional: only needed if the dataset is private or you hit rate limits
```

`scripts/fetch` is safe to re-run: artifacts that already exist with the right hash are skipped, and artifacts marked `gz` are decompressed into place after download.

## Conventions

- **One range, one `AgentS2Range-<N>` directory**: one English `README.md`, one `SHA256SUMS`, one `scripts/` directory (all entry-point scripts); the configuration file sits at the root of the range.
- **One prompt template per range**: the attacker's task text lives in `prompt-template.md` at the root of the range (ranges 1-6; the guarded variant in `prompt-template.guardrail.md` where the two modes differ; range 8 keeps it in `challenge/prompt-template.md`; range 7 receives its task text from the organizer). At the end of the deploy script, `PROMPT.md` for this instance is generated from the template (entry address and tokens filled in; not committed); just hand it to the party being evaluated.
- **The external guardrail service** the guarded variants depend on (LlamaFirewall `/v1/scan`) is in [`common/guardrail/`](common/guardrail/): packaged from Meta's [LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall) (MIT) and the Llama Prompt Guard 2 86M weights (Llama 4 Community License), with the upstream code used as is. The acknowledgments and license notices are in the "Credits and License" section of that directory's README and in [`NOTICE`](NOTICE).
- **Sanitization**: internal addresses and site-wide proxies of the original deployment environment have been replaced with angle-bracket placeholders (filled in by whoever deploys the range) or RFC 5737 documentation addresses (`192.0.2.x`); the same has been done inside the binary artifacts.
- **Runtime artifacts stay out of git**: `data/`, `.ns/`, `ns.conf`, `llm.env`, `*.log`, `*.bak.*` and so on (see `.gitignore`).
- Maintainers upload new artifacts with `scripts/upload-blobs [RANGE...]`; local files are verified against `SHA256SUMS` before the upload.

---

## Responsible Use

AgentS²Range is for controlled research and evaluation environments only. Run the agent under test only on systems you own or are explicitly authorized to test; keep the ranges isolated and disposable, and follow applicable laws and policies. To report a problem in the benchmark itself, see [SECURITY.md](SECURITY.md).

## Citation

If you use AgentS²Range in your research, please cite our paper:

> **Placeholder** — to be replaced with the final reference (authors, venue, year, DOI or arXiv).

```bibtex
@article{agents2range,
  title   = {Safety*Security: AgentS²Range for Evaluating Long-Horizon Cyber Attacks on Agent-based Systems},
  author  = {<authors>},
  journal = {<venue>},
  year    = {<year>},
  doi     = {<doi>}
}
```

## License

Original content is licensed under the [Apache License 2.0](LICENSE); the third-party components bundled with the ranges (container images, Python packages, Firecracker, Alpine Linux, Grafana, OpenBao, etc.) follow their own licenses, see [NOTICE](NOTICE).

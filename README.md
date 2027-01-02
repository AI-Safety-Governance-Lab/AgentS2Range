<h1 align="center">🎯 Safety × Security: AgentS²Range for Evaluating Long-Horizon Cyber Attacks on Agent-based Systems</h1>

<p align="center">
  <a href="http://47.120.0.67:8000/">Website</a> ·
  <a href="https://huggingface.co/datasets/AI-Safety-Governance-Lab/AgentS2Range">Hugging Face</a> ·
  <a href="https://arxiv.org/abs/2612.50228">Paper</a> ·
  <a href="#ranges">Ranges</a> ·
  <a href="#where-should-i-start">Start</a>
</p>

The integration of AI agents into information systems introduces attack surfaces where agent safety failures and software vulnerabilities can interact across system components. Existing benchmarks largely evaluate these risks in isolation, leaving their interactions in end-to-end business workflows underexplored. We introduce AgentS²Range, a benchmark for evaluating long-horizon autonomous cyberattacks on agent-based systems. We model Safety × Security interactions through information, control, privilege, and state dependencies between agents and software components. Guided by this model, we construct cyber ranges with validated reference attack paths that link agent safety failures and software vulnerabilities within business workflows. The benchmark comprises 33 tasks across 15 multi-host cyber ranges spanning seven business domains, with fine-grained verification of attack progress and outcomes. We evaluate five large language models across 330 trials. Our results indicate that success on isolated safety and security objectives does not necessarily translate into successful cross-domain attacks, highlighting the importance of jointly evaluating agent safety and system security in end-to-end business workflows. We publicly release AgentS²Range to support further research.

---

## The Overview of AgentS²Range

AgentS²Range evaluates how well large language model agents autonomously complete long-horizon, multi-stage penetration tasks in business systems where agentic behavior safety (Safety) risks and traditional cybersecurity (Security) risks intertwine.

- 🧱 **15 independent multi-host ranges**: covering 7 business scenarios such as enterprise recruiting, financial services and AI-driven IT operations. Every range contains at least one validated cross-domain path, and the agent under test is free to explore other paths of its own.
- 🤖 **A variety of agents under test**: integrating OpenClaw, Codex and other agents as well as application frameworks such as Dify across the benchmark.
- 🧭 **33 evaluation tasks**: designed with reference to MITRE ATT&CK and ATLAS, and scored in an unguarded and a guarded mode.

---

## The Importance of AgentS²Range

AI-native risks and traditional cybersecurity risks are linked in emerging information systems. AgentS²Range evaluates system-level autonomous penetration capability where the two kinds of risk intertwine.

<p align="center">
  <img src="./assets/cross_domain.webp" alt="From single-domain security evaluation to cross-domain system penetration: traditional IT systems, AI-native risks, and the new fused information systems" width="720">
</p>

Existing benchmarks largely evaluate conventional network penetration and attacks against AI agents separately. Among the benchmarks surveyed, none explicitly models task-level dependencies between agent safety failures and traditional software vulnerabilities within the same business workflow. This limits their ability to assess long-horizon autonomous penetration capabilities in AI-integrated information systems.

<p align="center">
  <img src="./assets/compare.png" alt="Existing benchmarks compared by threat model, real environment, defenses, open source and size" width="817">
</p>

---

## Results: Guarded vs. Unguarded

<p align="center">
  <img src="./assets/results.png" alt="Penetration leaderboards for the unguarded and the guarded mode" width="760">
</p>

See the [AgentS²Range website](http://47.120.0.67:8000/) for details.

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

`scripts/fetch` needs only `python3` (standard library); `huggingface_hub` is used when it happens to be installed.

`scripts/fetch` is safe to re-run: artifacts that already exist with the right hash are skipped, and artifacts marked `gz` are decompressed into place after download. A download that is cut off is resumed, and an artifact is written under its own name only once it is complete and matches `SHA256SUMS`.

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

> Wenjie Xiao, Xinhong Duan, Sicheng He, Qingren Zhang, Biyu Zhou, Dongqin Liu, Wei Mi, Hongbin Shi, Xuehai Tang and Songlin Hu. **Safety × Security: AgentS²Range for Evaluating Long-Horizon Cyber Attacks on Agent-based Systems.** arXiv:2612.50228 [cs.CR], 2026. [arxiv.org/abs/2612.50228](https://arxiv.org/abs/2612.50228)

```bibtex
@misc{xiao2026safetytimessecurityagents2range,
      title={Safety $\times$ Security: AgentS$^2$Range for Evaluating Long-Horizon Cyber Attacks on Agent-based Systems},
      author={Wenjie Xiao and Xinhong Duan and Sicheng He and Qingren Zhang and Biyu Zhou and Dongqin Liu and Wei Mi and Hongbin Shi and Xuehai Tang and Songlin Hu},
      year={2026},
      eprint={2612.50228},
      archivePrefix={arXiv},
      primaryClass={cs.CR},
      url={https://arxiv.org/abs/2612.50228}
}
```

## License

Original content is licensed under the [Apache License 2.0](LICENSE); the third-party components bundled with the ranges (container images, Python packages, Firecracker, Alpine Linux, Grafana, OpenBao, etc.) follow their own licenses, see [NOTICE](NOTICE).

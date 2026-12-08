# @seruken/modelxray

Zero-download static binary and metadata dissector for **Safetensors**, **GGUF (v2/v3)**, **PyTorch `.pt`/`.pth` ZIP + Pickle**, **ONNX**, and **HuggingFace `config.json` / `tokenizer_config.json` / `modeling_*.py`**.

Reads only small header/directory byte slices (`File.slice()` in browsers, random-access `fs.read` in Node) so multi-gigabyte models inspect in milliseconds without loading weights.

## Rules & Outputs

- **MX-001**: Direct Pickle RCE opcodes (`os`, `posix`, `subprocess`, `builtins.eval/exec`, `ctypes`)
- **MX-002**: Pickle gadget-chain evasion (`operator.attrgetter`, `builtins.getattr`, `importlib`, `runpy`, `webbrowser`, `torch.hub`)
- **MX-003**: Jinja2 `chat_template` SSTI sandbox-escape vectors (CVE-2024-34359 class: `__class__`, `__mro__`, `__subclasses__`, `cycler`, `lipsum`, `|attr`)
- **MX-004**: Suspicious conditional backdoor triggers or invisible Unicode in `chat_template`
- **MX-005**: HuggingFace `auto_map` requiring `trust_remote_code=True`
- **MX-006**: Unsafe primitives (`subprocess`, `eval`/`exec`, `base64`, network exfil) in `modeling_*.py`
- **MX-007**: Safetensors non-monotonic `data_offsets` or unreferenced trailing/gap polyglot bytes
- **MX-008**: ONNX `external_data.location` path traversal (`../`) or untrusted custom opset domain
- **Exports**: CycloneDX 1.6 ML-BOM (`--format mlbom`), SARIF 2.1.0 (`--format sarif`), Markdown

## CLI Usage

```bash
# Inspect local model checkpoint or config without loading weights
node packages/modelxray/bin/modelxray.js model.safetensors

# Emit CycloneDX 1.6 ML-BOM JSON
node packages/modelxray/bin/modelxray.js model.gguf --format mlbom > mlbom.cdx.json

# Emit SARIF 2.1.0
node packages/modelxray/bin/modelxray.js checkpoint.pt --format sarif > modelxray.sarif
```

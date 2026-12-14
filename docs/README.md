# XDP-L2-Guard Documentation

This directory contains the technical documentation for **XDP-L2-Guard**.

## Core Documentation
- **[Architecture Overview](architecture.md)** — Split-plane kernel/user-space design, packet flow, eBPF maps layout, and MITRE ATT&CK / D3FEND alignment.
- **[Developer Guide](development.md)** — CO-RE compilation, isolated network namespace testing, `bpftool` diagnostics, and the v2.0 engineering roadmap.
- **[Comprehensive Engineering Manual (LaTeX)](technical_guide.tex)** — In-depth technical reference combining data plane implementation details, control plane orchestration, and operational diagnostics (also available in Polish: [technical_guide_pl.tex](technical_guide_pl.tex) and compiled PDF: [technical_guide.pdf](technical_guide.pdf)).

## Compilation Instructions (LaTeX Manual)
To generate the PDF from the `.tex` source:

```bash
# Using standard pdflatex (Ubuntu/Debian)
sudo apt-get install texlive-latex-extra texlive-fonts-recommended texlive-science
pdflatex technical_guide.tex
```
*Alternatively, you can upload the `.tex` file to a cloud compiler like Overleaf.*

## Other Resources
- **[Project Root README](../README.md)** — High-level project overview and quickstart instructions.
- **[3-Node Namespace Walkthrough](../scripts/example/README.md)** — Step-by-step demonstration guide.

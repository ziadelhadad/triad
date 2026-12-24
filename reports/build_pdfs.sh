#!/usr/bin/env bash
# Build the submission PDFs from Markdown. Requires: pandoc + weasyprint.
#   pip install weasyprint && sudo apt-get install -y pandoc
# Final submission names per Dr. Hataba: Team_<ID>_CNC<418|411|419>_Report.pdf — set TEAM_ID.
set -euo pipefail
cd "$(dirname "$0")/.."
TEAM_ID="${TEAM_ID:-TBD}"
OUT="reports/pdf"; mkdir -p "$OUT"
CSS="$OUT/style.css"
cat > "$CSS" <<'CSSEOF'
@page { size: A4; margin: 2cm; @bottom-center { content: counter(page) " / " counter(pages); color:#888; font-size:9pt; } }
body { font: 10.5pt/1.5 "DejaVu Sans", sans-serif; color:#1a1a1a; }
h1 { font-size:19pt; color:#0b3d66; border-bottom:2px solid #0b3d66; padding-bottom:4px; }
h2 { font-size:13pt; color:#0b3d66; margin-top:1.1em; }
h3 { font-size:11pt; color:#333; }
table { border-collapse:collapse; width:100%; font-size:9pt; margin:0.6em 0; }
th,td { border:1px solid #bbb; padding:4px 6px; text-align:left; vertical-align:top; }
th { background:#eef3f8; }
code { background:#f2f4f7; padding:1px 3px; border-radius:3px; font-size:9pt; }
pre { background:#f6f8fa; padding:8px; border-radius:5px; font-size:8.5pt; overflow:hidden; }
blockquote { border-left:3px solid #d29922; background:#fff8e6; padding:6px 10px; color:#5a4a1a; }
CSSEOF
declare -A MAP=(
  [CNC418_RedTeam_Report.md]="Team_${TEAM_ID}_CNC418_Report.pdf"
  [CNC411_BlueTeam_Report.md]="Team_${TEAM_ID}_CNC411_Report.pdf"
  [CNC419_GRC_Report.md]="Team_${TEAM_ID}_CNC419_Report.pdf"
  [../docs/submission/SRS.md]="Team_${TEAM_ID}_SRS.pdf"
  [../docs/submission/Business_Model_Canvas.md]="Team_${TEAM_ID}_Business_Model_Canvas.pdf"
  [Bonus_Integration_WriteUp.md]="Team_${TEAM_ID}_Bonus_Integration.pdf"
)
for src in "${!MAP[@]}"; do
  out="$OUT/${MAP[$src]}"
  pandoc "reports/$src" -o "$out" --pdf-engine=weasyprint --css="$CSS" --metadata title="" 2>/dev/null \
    && echo "built $out" || echo "FAILED $src"
done

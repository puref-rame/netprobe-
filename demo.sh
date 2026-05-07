#!/bin/bash
source .venv/bin/activate
echo "🔍 NetProbe Demo — DPI Audit"
netprobe --input <(echo -e "example.com:443\ngoogle.com:443\ncloudflare.com:443") \
         --trusted-ranges <(echo -e "104.16.0.0/12\n172.66.0.0/16") \
         --dpi --skip-tls \
         --output demo_report.json \
         --timeout 5.0 \
         --concurrency 10 \
         --log-level INFO
echo "📊 Результаты:"
python -m json.tool demo_report.json | head -40

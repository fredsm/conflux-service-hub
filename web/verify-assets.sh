#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cmp node_modules/react/umd/react.production.min.js ../internal/management/web/react.js
cmp node_modules/react-dom/umd/react-dom.production.min.js ../internal/management/web/react-dom.js
cmp node_modules/react/LICENSE ../internal/management/web/react.LICENSE.txt
cmp node_modules/react-dom/LICENSE ../internal/management/web/react-dom.LICENSE.txt

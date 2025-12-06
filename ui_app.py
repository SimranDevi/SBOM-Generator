from __future__ import annotations

import importlib
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Set

from flask import Flask, jsonify, render_template, request, send_from_directory
 
REPO_ROOT = Path(__file__).resolve().parent
SBOM_MODULE_PATH = REPO_ROOT / "sbom-tools"
if str(SBOM_MODULE_PATH) not in sys.path:
    sys.path.insert(0, str(SBOM_MODULE_PATH))

# Lazy import - only import when needed to speed up app startup
_config = None
_scanner_class = None

def get_config():
    """Lazy import of Config class"""
    global _config
    if _config is None:
        from sbom import Config  # type: ignore
        _config = Config
    return _config

def get_scanner_class():
    """Lazy import of SBOMScanner class"""
    global _scanner_class
    if _scanner_class is None:
        from sbom import SBOMScanner  # type: ignore
        # Verify SBOMScanner has required methods
        if not hasattr(SBOMScanner, 'get_report'):
            raise RuntimeError("SBOMScanner class is missing 'get_report' method. Please check sbom.py file.")
        _scanner_class = SBOMScanner
    return _scanner_class


@dataclass
class TreeNode:
    name: str
    children: List["TreeNode"]


def build_dependency_tree(graph: List[Dict[str, str]]) -> List[Dict[str, object]]:
    """
    Build a dependency tree structure from the flat dependency graph.
    Returns a list of root nodes with children in recursive dictionaries.
    """
    children_map: Dict[str, List[str]] = {}
    child_counts: Dict[str, int] = {}

    for edge in graph:
        parent = edge.get("parent")
        child = edge.get("child")
        if not parent or not child:
            continue

        children_map.setdefault(parent, []).append(child)
        child_counts[child] = child_counts.get(child, 0) + 1
        child_counts.setdefault(parent, child_counts.get(parent, 0))

    all_nodes = set(children_map.keys()) | set(child_counts.keys())
    roots = [node for node in all_nodes if child_counts.get(node, 0) == 0]
    if not roots and all_nodes:
        roots = sorted(all_nodes)

    def build_node(name: str, visited: Set[str]) -> TreeNode:
        if name in visited:
            return TreeNode(name=name, children=[])

        visited = set(visited)
        visited.add(name)

        children = [
            build_node(child, visited)
            for child in sorted(children_map.get(name, []))
        ]
        return TreeNode(name=name, children=children)

    tree = [build_node(root, set()) for root in sorted(roots)]
    return [
        {"name": node.name, "children": _serialize_child_nodes(node.children)}
        for node in tree
    ]


def _serialize_child_nodes(children: List[TreeNode]) -> List[Dict[str, object]]:
    serialized: List[Dict[str, object]] = []
    for child in children:
        serialized.append(
            {"name": child.name, "children": _serialize_child_nodes(child.children)}
        )
    return serialized


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder="ui/templates",
        static_folder="ui/static",
    )

    # Initialize directories lazily (only when needed) to speed up app creation
    # Config.init_directories()  # Moved to be called only when scanning

    app.config["scanner_lock"] = threading.Lock()

    @app.after_request
    def add_no_cache_headers(response):
        """Add no-cache headers to JavaScript files"""
        if response.content_type and 'javascript' in response.content_type:
            response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '0'
        return response

    @app.route("/")
    def index():
        # Don't load Config - just use a default path string to avoid slow import
        # The actual path will be resolved when needed
        reports_dir = str(REPO_ROOT / "reports")
        import time
        # Use timestamp for cache busting - changes every second
        cache_buster = int(time.time())
        return render_template(
            "index.html",
            reports_dir=reports_dir,
            default_target="",
            cache_buster=cache_buster,
        )

    @app.route("/api/scan", methods=["POST"])
    def scan():
        payload = request.get_json(silent=True) or {}
        target = payload.get("target")

        if not target:
            return jsonify({"error": "Target repository or path is required"}), 400

        # Get scan options from payload - vulnerability scanning is always enabled
        skip_vuln = False  # Always include vulnerability scanning
        use_cache = payload.get("useCache", True)
        shallow_clone = payload.get("shallowClone", True)

        # Lazy import - only load when actually scanning
        Config = get_config()
        SBOMScanner = get_scanner_class()
        
        # Initialize directories before scanning
        Config.init_directories()
        
        lock: threading.Lock = app.config["scanner_lock"]
        try:
            with lock:
                scanner = SBOMScanner(use_cache=use_cache, shallow_clone=shallow_clone, skip_vuln=skip_vuln)
                scan_id = scanner.scan(target)
                report = scanner.get_report(scan_id) if scan_id else None
        except (FileNotFoundError, ValueError) as exc:
            error_msg = str(exc)
            print(f"[ERROR] Scan failed: {error_msg}", file=sys.stderr)
            return jsonify({"error": error_msg}), 400
        except Exception as exc:  # pragma: no cover
            error_msg = str(exc)
            print(f"[ERROR] Unexpected error during scan: {error_msg}", file=sys.stderr)
            import traceback
            traceback.print_exc()
            return jsonify({"error": f"Scan failed: {error_msg}"}), 500

        if not scan_id:
            error_msg = "Scan failed - no scan ID returned"
            print(f"[ERROR] {error_msg}", file=sys.stderr)
            return jsonify({"error": error_msg}), 500

        if not report:
            error_msg = "Report not found after scan"
            print(f"[ERROR] {error_msg}", file=sys.stderr)
            return jsonify({"error": error_msg}), 500

        dependency_tree = build_dependency_tree(report.get("dependency_graph", []))

        report["dependency_tree"] = dependency_tree
        
        # Ensure database_message exists in report (default empty string if not set)
        if "database_message" not in report:
            report["database_message"] = ""

        return jsonify({"scanId": scan_id, "report": report})

    @app.route("/api/reports", methods=["GET"])
    def list_reports():
        Config = get_config()
        SBOMScanner = get_scanner_class()
        use_cache = request.args.get("useCache", "true").lower() != "false"
        shallow_clone = request.args.get("fullClone", "false").lower() != "true"
        scanner = SBOMScanner(use_cache=use_cache, shallow_clone=shallow_clone)
        reports = scanner.list_reports()
        return jsonify({"reports": reports})

    @app.route("/reports/<path:filename>", methods=["GET"])
    def download_report(filename: str):
        # Lazy load Config only when downloading
        Config = get_config()
        return send_from_directory(Config.REPORTS_DIR, filename, as_attachment=True)
    
    @app.route("/health")
    def health():
        """Simple health check endpoint - responds immediately"""
        return jsonify({"status": "ok", "message": "Server is running"}), 200

    return app


if __name__ == "__main__":
    import sys
    
    # Try to use waitress (production WSGI server) if available
    # This handles long-running requests much better than Flask dev server
    try:
        from waitress import serve
        print("Waitress found - using production server...")
    except ImportError as e:
        print(f"Waitress not found: {e}")
        print("Falling back to Flask development server...")
        application = create_app()
        print("=" * 60)
        print("Starting Flask development server...")
        print("=" * 60)
        print("\n" + "=" * 60)
        print("  SERVER IS RUNNING!")
        print("=" * 60)
        print("  Open your browser and go to:")
        print("  👉  http://127.0.0.1:5000")
        print("=" * 60)
        print("\nWARNING: Using Flask development server")
        print("This server has a 120-second timeout limit.")
        print("For large repositories, install waitress:")
        print("  pip install waitress")
        print("Then restart the server.")
        print("\nPress Ctrl+C to stop the server\n")
        print("=" * 60 + "\n")
        
        # Try to open browser automatically
        try:
            import webbrowser
            import time
            # Wait a moment for server to start, then open browser
            def open_browser():
                time.sleep(1.5)
                webbrowser.open("http://127.0.0.1:5000")
            import threading
            threading.Thread(target=open_browser, daemon=True).start()
        except Exception:
            pass  # If browser opening fails, just continue
        
        application.run(debug=True, threaded=True, use_reloader=False)
        sys.exit(0)
    
    # If we get here, waitress is available
    try:
        application = create_app()
        print("=" * 60)
        print("Starting server with Waitress (production WSGI server)")
        print("This server can handle long-running scans without timeout issues.")
        print("=" * 60)
        print("\n" + "=" * 60)
        print("  SERVER IS RUNNING!")
        print("=" * 60)
        print("  Open your browser and go to:")
        print("  👉  http://127.0.0.1:5000")
        print("=" * 60)
        print("\nPress Ctrl+C to stop the server\n")
        print("=" * 60 + "\n")
        
        # Try to open browser automatically
        try:
            import webbrowser
            import time
            # Wait a moment for server to start, then open browser
            def open_browser():
                time.sleep(1.5)
                webbrowser.open("http://127.0.0.1:5000")
            import threading
            threading.Thread(target=open_browser, daemon=True).start()
        except Exception:
            pass  # If browser opening fails, just continue
        
        serve(application, host="127.0.0.1", port=5000, threads=4)
    except Exception as e:
        print(f"Error starting server: {e}")
        print("Falling back to Flask development server...")
        application = create_app()
        print("=" * 60)
        print("Starting Flask development server...")
        print("=" * 60)
        print("\n" + "=" * 60)
        print("  SERVER IS RUNNING!")
        print("=" * 60)
        print("  Open your browser and go to:")
        print("  👉  http://127.0.0.1:5000")
        print("=" * 60)
        print("\nWARNING: Using Flask development server")
        print("This server has a 120-second timeout limit.")
        print("\nPress Ctrl+C to stop the server\n")
        print("=" * 60 + "\n")
        
        # Try to open browser automatically
        try:
            import webbrowser
            import time
            # Wait a moment for server to start, then open browser
            def open_browser():
                time.sleep(1.5)
                webbrowser.open("http://127.0.0.1:5000")
            import threading
            threading.Thread(target=open_browser, daemon=True).start()
        except Exception:
            pass  # If browser opening fails, just continue
        
        application.run(debug=True, threaded=True, use_reloader=False)


import getpass
import json
import os
import readline
import sys
from pathlib import Path
from urllib.parse import urlparse

from core.dispatcher import run_credentialed_pipeline, run_unauthenticated_pipeline

BOLD = "\033[1m"
RESET = "\033[0m"


def print_banner():
    banner = f"""
{BOLD}###################################################################
##                                                               ##
##  ███████╗ █████╗ ██╗███╗   ██╗████████╗                        ##
##  ██╔════╝██╔══██╗██║████╗  ██║╚══██╔══╝                        ##
##  ███████║███████║██║██╔██╗ ██║   ██║                           ##
##  ╚════██║██╔══██║██║██║╚██╗██║   ██║                           ##
##  ███████║██║  ██║██║██║ ╚████║   ██║                           ##
##  ╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝   ╚═╝                           ##
##                                                               ##
##     [SAINT Sovereign - Policy-Enforced VAPT Console]          ##
##     [Powered by OWASP ZAP, Nmap, Nikto & ReportLab]             ##
##     Developed & Compiled by Donald Koketso                    ##
###################################################################{RESET}
    """
    print(banner)


def _extract_host(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or "").strip().lower()


def _prompt_roe_gate(target: str, allowlist: set[str], active_probes: bool) -> bool:
    host = _extract_host(target)
    if not host:
        print("[-] RoE blocked: unable to parse target hostname.")
        return False
    if allowlist and host not in allowlist:
        print(f"[-] RoE blocked: host '{host}' is outside allowlist {sorted(allowlist)}.")
        return False
    if active_probes:
        ack = input(f"[!] Active probes ENABLED for '{host}'. Type 'APPROVED' to confirm RoE: ").strip()
        if ack != "APPROVED":
            print("[-] RoE blocked: explicit active-probe approval not granted.")
            return False
    return True


def _inspect_artifacts(root: Path = Path(".")):
    candidates = sorted(
        root.glob("**/diff_summary.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        print("[-] No Sovereign artifact bundles (diff_summary.json) found yet.")
        return

    run_dir = candidates[0].parent
    print(f"\n{BOLD}[Sovereign Artifact Bundle]{RESET} {run_dir}")
    for name in ("proof_manifest.json", "saint.sarif.json", "diff_summary.json", "saint_executive_report.pdf"):
        p = run_dir / name
        print(f"  - {name}: {'present' if p.exists() else 'missing'}")

    manifest_path = run_dir / "proof_manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            digest = manifest.get("bundle_sha256") or manifest.get("sha256") or "n/a"
            print(f"  - bundle_sha256: {digest}")
        except Exception as exc:
            print(f"  - proof_manifest.json parse error: {exc}")

    diff_data = json.loads(candidates[0].read_text(encoding="utf-8"))
    print(
        "  - diff: "
        f"new={diff_data.get('new_count', 0)} | "
        f"persistent={diff_data.get('persistent_count', 0)} | "
        f"remediated={diff_data.get('remediated_count', 0)} | "
        f"regressed={diff_data.get('regressed_count', 0)}"
    )


def main_menu():
    allowlist: set[str] = {"httpbin.org", "localhost", "127.0.0.1"}
    active_probes = False

    while True:
        print_banner()
        print(f"{BOLD}[SAINT SOVEREIGN ENTERPRISE CONSOLE]{RESET}")
        print(f"RoE Allowlist: {', '.join(sorted(allowlist)) or '(none)'} | Active Probes: {'ON' if active_probes else 'OFF'}")
        print("1. Unauthenticated Scan & Executive Report")
        print("2. Credentialed Scan & Executive Report")
        print("3. Inspect Latest Sovereign Artifacts")
        print("4. Configure RoE Allowlist & Active-Probe Toggle")
        print("5. Exit")

        choice = input("\nsaint-toolkit> ").strip()

        if choice == "1":
            print(f"\n{BOLD}[?] Enter target URL for unauthenticated scan [default: http://httpbin.org/get]:{RESET}")
            target = input("-> ").strip() or "http://httpbin.org/get"
            if _prompt_roe_gate(target, allowlist, active_probes):
                os.environ["SAINT_ACTIVE_PROBES"] = "1" if active_probes else "0"
                run_unauthenticated_pipeline(target)
            input("\nPress Enter to return to the main menu...")
        elif choice == "2":
            print(f"\n{BOLD}[?] Enter target URL for credentialed scan:{RESET}")
            target = input("-> ").strip() or "http://httpbin.org/get"
            if _prompt_roe_gate(target, allowlist, active_probes):
                print(f"\n{BOLD}[?] Enter username / API key:{RESET}")
                user = input("-> ").strip()
                print(f"\n{BOLD}[?] Enter password / token:{RESET}")
                passwd = (
                    os.getenv("SAINT_SCAN_SECRET")
                    or (getpass.getpass("-> ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n"))
                ).strip()
                os.environ["SAINT_ACTIVE_PROBES"] = "1" if active_probes else "0"
                run_credentialed_pipeline(target, user, passwd)
            input("\nPress Enter to return to the main menu...")
        elif choice == "3":
            _inspect_artifacts()
            input("\nPress Enter to return to the main menu...")
        elif choice == "4":
            raw_hosts = input("Enter comma-separated allowlist hosts (blank to keep current): ").strip()
            if raw_hosts:
                allowlist = {_extract_host(h) for h in raw_hosts.split(",") if _extract_host(h)}
            toggle = input("Enable active probes? [y/N]: ").strip().lower()
            active_probes = toggle in ("y", "yes")
        elif choice == "5" or choice.lower() == "exit":
            print("[*] Exiting toolkit...")
            sys.exit(0)
        else:
            print("[-] Invalid option. Please select 1-5.")


if __name__ == "__main__":
    main_menu()

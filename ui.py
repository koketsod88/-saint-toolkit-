import getpass
import readline
import sys
import os
from core.dispatcher import run_unauthenticated_pipeline, run_credentialed_pipeline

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
##        [Vulnerability Assessment & Penetration Testing]       ##
##        [Powered by OWASP ZAP, Nmap, Nikto & ReportLab]        ##
##        Developed & Compiled by Donald Koketso                 ##
###################################################################{RESET}
    """
    print(banner)

def main_menu():
    while True:
        print_banner()
        print(f"{BOLD}[SAINT TOOLKIT ENTERPRISE CONSOLE]{RESET}")
        print("1. Unauthenticated Scan & Executive Report")
        print("2. Credentialed Scan & Executive Report")
        print("3. Exit")
        
        choice = input("\nsaint-toolkit> ").strip()
        
        if choice == "1":
            print(f"\n{BOLD}[?] Enter target URL for unauthenticated scan [default: http://httpbin.org/get]:{RESET}")
            target = input("-> ").strip() or "http://httpbin.org/get"
            run_unauthenticated_pipeline(target)
            input("\nPress Enter to return to the main menu...")
        elif choice == "2":
            print(f"\n{BOLD}[?] Enter target URL for credentialed scan:{RESET}")
            target = input("-> ").strip() or "http://httpbin.org/get"
            print(f"\n{BOLD}[?] Enter username / API key:{RESET}")
            user = input("-> ").strip()
            print(f"\n{BOLD}[?] Enter password / token:{RESET}")
            passwd = (os.getenv("SAINT_SCAN_SECRET") or (getpass.getpass("-> ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n"))).strip()
            run_credentialed_pipeline(target, user, passwd)
            input("\nPress Enter to return to the main menu...")
        elif choice == "3" or choice.lower() == "exit":
            print("[*] Exiting toolkit...")
            sys.exit(0)
        else:
            print("[-] Invalid option. Please select 1, 2, or 3.")

if __name__ == "__main__":
    main_menu()

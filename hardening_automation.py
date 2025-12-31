#!/usr/bin/env python3
"""
Linux Host Hardening Automation Tool
Implements CIS Ubuntu 20.04 LTS Level 1 Benchmark checks
"""

import os
import sys
import json
import subprocess
import datetime
import shutil
import pwd
import grp
from pathlib import Path
from typing import Dict, List, Tuple, Any
import argparse

class HardeningAuditor:
    """Main class for security auditing and hardening"""
    
    def __init__(self, backup_dir: str = "/var/backups/hardening"):
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.results = {
            "timestamp": datetime.datetime.now().isoformat(),
            "hostname": subprocess.getoutput("hostname"),
            "checks": [],
            "changes_applied": [],
            "failures": []
        }
        self.backup_manifest = []
        
    def run_command(self, cmd: str, shell: bool = True) -> Tuple[int, str, str]:
        """Execute shell command and return results"""
        try:
            result = subprocess.run(
                cmd,
                shell=shell,
                capture_output=True,
                text=True,
                timeout=30
            )
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, "", "Command timeout"
        except Exception as e:
            return -1, "", str(e)
    
    def backup_file(self, filepath: str) -> bool:
        """Create backup of file before modification"""
        try:
            src = Path(filepath)
            if not src.exists():
                return True
            
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_name = f"{src.name}_{timestamp}.bak"
            backup_path = self.backup_dir / backup_name
            
            shutil.copy2(src, backup_path)
            self.backup_manifest.append({
                "original": str(src),
                "backup": str(backup_path),
                "timestamp": timestamp
            })
            return True
        except Exception as e:
            print(f"Backup failed for {filepath}: {e}")
            return False
    
    def check_ssh_config(self) -> Dict[str, Any]:
        """CIS 5.2.x - SSH Server Configuration"""
        check_result = {
            "id": "5.2",
            "title": "SSH Server Configuration",
            "status": "PASS",
            "details": [],
            "remediation": []
        }
        
        ssh_config = "/etc/ssh/sshd_config"
        required_settings = {
            "Protocol": "2",
            "PermitRootLogin": "no",
            "PasswordAuthentication": "no",
            "PermitEmptyPasswords": "no",
            "X11Forwarding": "no",
            "MaxAuthTries": "4",
            "IgnoreRhosts": "yes",
            "HostbasedAuthentication": "no",
            "ClientAliveInterval": "300",
            "ClientAliveCountMax": "0",
            "LogLevel": "INFO"
        }
        
        if not Path(ssh_config).exists():
            check_result["status"] = "FAIL"
            check_result["details"].append("SSH config file not found")
            return check_result
        
        with open(ssh_config, 'r') as f:
            config_lines = f.readlines()
        
        for setting, expected_value in required_settings.items():
            found = False
            correct = False
            
            for line in config_lines:
                line = line.strip()
                if line.startswith('#') or not line:
                    continue
                
                parts = line.split(None, 1)
                if len(parts) >= 2 and parts[0] == setting:
                    found = True
                    if parts[1] == expected_value:
                        correct = True
                    break
            
            if not found or not correct:
                check_result["status"] = "FAIL"
                check_result["details"].append(
                    f"{setting} not set correctly (expected: {expected_value})"
                )
                check_result["remediation"].append(f"{setting} {expected_value}")
        
        return check_result
    
    def harden_ssh_config(self) -> bool:
        """Apply SSH hardening settings"""
        ssh_config = "/etc/ssh/sshd_config"
        
        if not self.backup_file(ssh_config):
            return False
        
        required_settings = {
            "Protocol": "2",
            "PermitRootLogin": "no",
            "PasswordAuthentication": "no",
            "PermitEmptyPasswords": "no",
            "X11Forwarding": "no",
            "MaxAuthTries": "4",
            "IgnoreRhosts": "yes",
            "HostbasedAuthentication": "no",
            "ClientAliveInterval": "300",
            "ClientAliveCountMax": "0",
            "LogLevel": "INFO"
        }
        
        try:
            with open(ssh_config, 'r') as f:
                lines = f.readlines()
            
            new_lines = []
            settings_added = set()
            
            for line in lines:
                stripped = line.strip()
                if stripped.startswith('#') or not stripped:
                    new_lines.append(line)
                    continue
                
                parts = stripped.split(None, 1)
                if len(parts) >= 2 and parts[0] in required_settings:
                    new_lines.append(f"{parts[0]} {required_settings[parts[0]]}\n")
                    settings_added.add(parts[0])
                else:
                    new_lines.append(line)
            
            # Add missing settings
            for setting, value in required_settings.items():
                if setting not in settings_added:
                    new_lines.append(f"{setting} {value}\n")
            
            with open(ssh_config, 'w') as f:
                f.writelines(new_lines)
            
            # Restart SSH service
            self.run_command("systemctl restart sshd")
            
            self.results["changes_applied"].append({
                "component": "SSH Configuration",
                "action": "Hardened SSH settings applied",
                "file": ssh_config
            })
            return True
            
        except Exception as e:
            print(f"Failed to harden SSH config: {e}")
            return False
    
    def check_file_permissions(self) -> Dict[str, Any]:
        """CIS 6.1.x - System File Permissions"""
        check_result = {
            "id": "6.1",
            "title": "System File Permissions",
            "status": "PASS",
            "details": [],
            "remediation": []
        }
        
        critical_files = {
            "/etc/passwd": "0644",
            "/etc/shadow": "0640",
            "/etc/group": "0644",
            "/etc/gshadow": "0640",
            "/etc/ssh/sshd_config": "0600"
        }
        
        for filepath, expected_perm in critical_files.items():
            path = Path(filepath)
            if not path.exists():
                continue
            
            actual_perm = oct(path.stat().st_mode)[-4:]
            if actual_perm != expected_perm:
                check_result["status"] = "FAIL"
                check_result["details"].append(
                    f"{filepath}: {actual_perm} (expected: {expected_perm})"
                )
                check_result["remediation"].append(f"chmod {expected_perm} {filepath}")
        
        return check_result
    
    def harden_file_permissions(self) -> bool:
        """Fix critical file permissions"""
        critical_files = {
            "/etc/passwd": 0o644,
            "/etc/shadow": 0o640,
            "/etc/group": 0o644,
            "/etc/gshadow": 0o640,
            "/etc/ssh/sshd_config": 0o600
        }
        
        try:
            for filepath, perm in critical_files.items():
                path = Path(filepath)
                if path.exists():
                    os.chmod(filepath, perm)
                    self.results["changes_applied"].append({
                        "component": "File Permissions",
                        "action": f"Set permissions to {oct(perm)} for {filepath}"
                    })
            return True
        except Exception as e:
            print(f"Failed to set file permissions: {e}")
            return False
    
    def check_password_policy(self) -> Dict[str, Any]:
        """CIS 5.3.x - PAM and Password Requirements"""
        check_result = {
            "id": "5.3",
            "title": "Password Policy",
            "status": "PASS",
            "details": [],
            "remediation": []
        }
        
        # Check password quality requirements
        pwd_quality_file = "/etc/security/pwquality.conf"
        if Path(pwd_quality_file).exists():
            with open(pwd_quality_file, 'r') as f:
                content = f.read()
                
            requirements = {
                "minlen": "14",
                "dcredit": "-1",
                "ucredit": "-1",
                "ocredit": "-1",
                "lcredit": "-1"
            }
            
            for req, value in requirements.items():
                if f"{req} = {value}" not in content and f"{req}={value}" not in content:
                    check_result["status"] = "FAIL"
                    check_result["details"].append(f"Password requirement {req} not properly set")
        else:
            check_result["status"] = "FAIL"
            check_result["details"].append("pwquality.conf not found")
        
        return check_result
    
    def check_installed_packages(self) -> Dict[str, Any]:
        """Check for unnecessary services and packages"""
        check_result = {
            "id": "2.x",
            "title": "Service Configuration",
            "status": "PASS",
            "details": [],
            "remediation": []
        }
        
        unnecessary_services = [
            "avahi-daemon",
            "cups",
            "isc-dhcp-server",
            "isc-dhcp-server6",
            "ldap",
            "nfs-server",
            "rpcbind",
            "rsync",
            "snmpd"
        ]
        
        returncode, stdout, _ = self.run_command("systemctl list-unit-files --type=service")
        
        if returncode == 0:
            for service in unnecessary_services:
                if service in stdout and "enabled" in stdout:
                    check_result["status"] = "WARN"
                    check_result["details"].append(f"Unnecessary service {service} is enabled")
                    check_result["remediation"].append(f"systemctl disable {service}")
        
        return check_result
    
    def check_firewall(self) -> Dict[str, Any]:
        """CIS 3.5.x - Firewall Configuration"""
        check_result = {
            "id": "3.5",
            "title": "Firewall Configuration",
            "status": "PASS",
            "details": [],
            "remediation": []
        }
        
        returncode, stdout, _ = self.run_command("ufw status")
        
        if returncode != 0:
            check_result["status"] = "FAIL"
            check_result["details"].append("UFW not installed or not accessible")
        elif "Status: inactive" in stdout:
            check_result["status"] = "FAIL"
            check_result["details"].append("UFW is not active")
            check_result["remediation"].append("ufw enable")
        
        return check_result
    
    def run_audit(self) -> Dict[str, Any]:
        """Run all security checks"""
        print("Starting security audit...")
        
        checks = [
            self.check_ssh_config(),
            self.check_file_permissions(),
            self.check_password_policy(),
            self.check_installed_packages(),
            self.check_firewall()
        ]
        
        self.results["checks"] = checks
        
        # Summary
        passed = sum(1 for c in checks if c["status"] == "PASS")
        failed = sum(1 for c in checks if c["status"] == "FAIL")
        warned = sum(1 for c in checks if c["status"] == "WARN")
        
        self.results["summary"] = {
            "total": len(checks),
            "passed": passed,
            "failed": failed,
            "warnings": warned
        }
        
        return self.results
    
    def apply_hardening(self) -> bool:
        """Apply hardening measures"""
        print("Applying hardening measures...")
        
        success = True
        
        # Run audit first
        self.run_audit()
        
        # Apply fixes for failed checks
        for check in self.results["checks"]:
            if check["status"] == "FAIL":
                if check["id"] == "5.2":
                    if not self.harden_ssh_config():
                        success = False
                elif check["id"] == "6.1":
                    if not self.harden_file_permissions():
                        success = False
        
        # Save backup manifest
        manifest_path = self.backup_dir / "manifest.json"
        with open(manifest_path, 'w') as f:
            json.dump(self.backup_manifest, f, indent=2)
        
        return success
    
    def rollback(self, manifest_file: str = None) -> bool:
        """Rollback changes using backup manifest"""
        if manifest_file is None:
            manifest_file = self.backup_dir / "manifest.json"
        
        try:
            with open(manifest_file, 'r') as f:
                manifest = json.load(f)
            
            for item in reversed(manifest):
                backup_path = Path(item["backup"])
                original_path = Path(item["original"])
                
                if backup_path.exists():
                    shutil.copy2(backup_path, original_path)
                    print(f"Restored: {original_path}")
            
            # Restart SSH if config was rolled back
            if any("/etc/ssh/sshd_config" in item["original"] for item in manifest):
                self.run_command("systemctl restart sshd")
            
            print("Rollback completed successfully")
            return True
            
        except Exception as e:
            print(f"Rollback failed: {e}")
            return False
    
    def generate_json_report(self, output_file: str = "compliance_report.json"):
        """Generate JSON compliance report"""
        with open(output_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        print(f"JSON report saved to: {output_file}")
    
    def generate_html_report(self, output_file: str = "compliance_report.html"):
        """Generate HTML compliance report"""
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Security Compliance Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 3px solid #4CAF50; padding-bottom: 10px; }}
        h2 {{ color: #555; margin-top: 30px; }}
        .summary {{ display: flex; gap: 20px; margin: 20px 0; }}
        .stat-box {{ flex: 1; padding: 20px; border-radius: 5px; text-align: center; }}
        .pass {{ background: #d4edda; color: #155724; }}
        .fail {{ background: #f8d7da; color: #721c24; }}
        .warn {{ background: #fff3cd; color: #856404; }}
        .info {{ background: #d1ecf1; color: #0c5460; }}
        .check {{ margin: 20px 0; padding: 15px; border-left: 4px solid #ddd; background: #f9f9f9; }}
        .check.PASS {{ border-left-color: #28a745; }}
        .check.FAIL {{ border-left-color: #dc3545; }}
        .check.WARN {{ border-left-color: #ffc107; }}
        .check-title {{ font-weight: bold; font-size: 18px; margin-bottom: 10px; }}
        .check-id {{ color: #666; font-size: 14px; }}
        .details {{ margin: 10px 0; }}
        .detail-item {{ padding: 5px 0; color: #666; }}
        .remediation {{ background: #fff; padding: 10px; border-radius: 3px; margin: 10px 0; font-family: monospace; font-size: 12px; }}
        .timestamp {{ color: #666; font-size: 14px; }}
        .changes {{ background: #e7f3ff; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .change-item {{ padding: 8px 0; border-bottom: 1px solid #ddd; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Security Compliance Report</h1>
        <p class="timestamp">Generated: {self.results['timestamp']}</p>
        <p class="timestamp">Hostname: {self.results['hostname']}</p>
        
        <h2>Summary</h2>
        <div class="summary">
            <div class="stat-box info">
                <h3>{self.results['summary']['total']}</h3>
                <p>Total Checks</p>
            </div>
            <div class="stat-box pass">
                <h3>{self.results['summary']['passed']}</h3>
                <p>Passed</p>
            </div>
            <div class="stat-box fail">
                <h3>{self.results['summary']['failed']}</h3>
                <p>Failed</p>
            </div>
            <div class="stat-box warn">
                <h3>{self.results['summary']['warnings']}</h3>
                <p>Warnings</p>
            </div>
        </div>
        
        <h2>Detailed Results</h2>
"""
        
        for check in self.results['checks']:
            status_class = check['status']
            html_content += f"""
        <div class="check {status_class}">
            <div class="check-title">
                <span class="check-id">[{check['id']}]</span> {check['title']}
                <span style="float: right; font-weight: bold; color: {'#28a745' if check['status'] == 'PASS' else '#dc3545' if check['status'] == 'FAIL' else '#ffc107'};">{check['status']}</span>
            </div>
"""
            
            if check['details']:
                html_content += '<div class="details"><strong>Issues Found:</strong>'
                for detail in check['details']:
                    html_content += f'<div class="detail-item">• {detail}</div>'
                html_content += '</div>'
            
            if check['remediation']:
                html_content += '<div class="remediation"><strong>Remediation:</strong><br>'
                for rem in check['remediation']:
                    html_content += f'{rem}<br>'
                html_content += '</div>'
            
            html_content += '</div>'
        
        if self.results['changes_applied']:
            html_content += '<h2>Changes Applied</h2><div class="changes">'
            for change in self.results['changes_applied']:
                html_content += f'<div class="change-item"><strong>{change["component"]}:</strong> {change["action"]}</div>'
            html_content += '</div>'
        
        html_content += """
    </div>
</body>
</html>
"""
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        print(f"HTML report saved to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Linux Host Hardening Automation Tool"
    )
    parser.add_argument(
        "action",
        choices=["audit", "harden", "rollback"],
        help="Action to perform"
    )
    parser.add_argument(
        "--backup-dir",
        default="/var/backups/hardening",
        help="Directory for backups (default: /var/backups/hardening)"
    )
    parser.add_argument(
        "--json-report",
        default="compliance_report.json",
        help="Output path for JSON report"
    )
    parser.add_argument(
        "--html-report",
        default="compliance_report.html",
        help="Output path for HTML report"
    )
    
    args = parser.parse_args()
    
    # Check if running as root
    if os.geteuid() != 0:
        print("Error: This script must be run as root")
        sys.exit(1)
    
    auditor = HardeningAuditor(backup_dir=args.backup_dir)
    
    if args.action == "audit":
        auditor.run_audit()
        auditor.generate_json_report(args.json_report)
        auditor.generate_html_report(args.html_report)
        
    elif args.action == "harden":
        if auditor.apply_hardening():
            print("Hardening completed successfully")
            auditor.generate_json_report(args.json_report)
            auditor.generate_html_report(args.html_report)
        else:
            print("Hardening completed with errors")
            sys.exit(1)
            
    elif args.action == "rollback":
        if auditor.rollback():
            print("Rollback completed successfully")
        else:
            print("Rollback failed")
            sys.exit(1)


if __name__ == "__main__":
    main()

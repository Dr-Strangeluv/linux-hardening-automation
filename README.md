# Linux Host Hardening Automation Tool

A comprehensive Python-based security hardening and compliance tool for Ubuntu 20.04 LTS servers, implementing CIS Level 1 benchmark checks.

## Features

- **Automated Security Auditing**: Performs comprehensive security checks based on CIS benchmarks
- **Hardening Enforcement**: Applies security configurations automatically
- **Backup & Rollback**: Creates backups before modifications with full rollback capability
- **Compliance Reporting**: Generates detailed reports in JSON and HTML formats
- **Modular Architecture**: Easy to extend with additional security checks

## Requirements

- Ubuntu Server 20.04 LTS
- Python 3.6 or higher
- Root/sudo privileges
- Required packages:
  ```bash
  sudo apt-get update
  sudo apt-get install python3 python3-pip ufw
  ```

## Installation

1. Clone or download the script:
   ```bash
   wget https://example.com/hardening_automation.py
   chmod +x hardening_automation.py
   ```

2. Ensure you have root privileges:
   ```bash
   sudo -i
   ```

## Usage

### 1. Audit Mode (Read-Only)

Perform a security audit without making any changes:

```bash
sudo python3 hardening_automation.py audit
```

This will:
- Run all security checks
- Generate compliance reports
- Create no backups or modifications

**Output Files:**
- `compliance_report.json` - Machine-readable report
- `compliance_report.html` - Human-readable report

### 2. Hardening Mode

Apply security hardening measures:

```bash
sudo python3 hardening_automation.py harden
```

This will:
- Run security audit
- Backup all files before modification
- Apply hardening configurations
- Generate compliance reports
- Create rollback manifest at `/var/backups/hardening/manifest.json`

**What Gets Hardened:**
- SSH server configuration
- System file permissions
- Password policies (if pwquality is installed)
- Firewall settings (UFW)

### 3. Rollback Mode

Restore system to pre-hardening state:

```bash
sudo python3 hardening_automation.py rollback
```

This will:
- Read the backup manifest
- Restore all modified files from backups
- Restart affected services (e.g., SSH)

### Advanced Options

```bash
# Custom backup directory
sudo python3 hardening_automation.py harden --backup-dir /custom/backup/path

# Custom report locations
sudo python3 hardening_automation.py audit \
    --json-report /path/to/report.json \
    --html-report /path/to/report.html

# Specify all options
sudo python3 hardening_automation.py harden \
    --backup-dir /opt/backups \
    --json-report /var/reports/compliance.json \
    --html-report /var/reports/compliance.html
```

## Security Checks Implemented

### CIS 5.2 - SSH Server Configuration
- Protocol 2 enforcement
- Root login disabled
- Password authentication disabled
- Empty passwords prohibited
- X11 forwarding disabled
- Maximum authentication attempts: 4
- Client alive interval: 300 seconds
- Logging level set to INFO

### CIS 6.1 - System File Permissions
- `/etc/passwd` - 0644
- `/etc/shadow` - 0640
- `/etc/group` - 0644
- `/etc/gshadow` - 0640
- `/etc/ssh/sshd_config` - 0600

### CIS 5.3 - Password Policy
- Minimum length: 14 characters
- Complexity requirements enforced
- Checks for pwquality configuration

### CIS 2.x - Service Configuration
- Identifies unnecessary services
- Warns about enabled services that should be disabled

### CIS 3.5 - Firewall Configuration
- Verifies UFW is installed and active

## Report Formats

### JSON Report Structure
```json
{
  "timestamp": "2024-12-30T10:30:00",
  "hostname": "server01",
  "summary": {
    "total": 5,
    "passed": 3,
    "failed": 2,
    "warnings": 0
  },
  "checks": [
    {
      "id": "5.2",
      "title": "SSH Server Configuration",
      "status": "FAIL",
      "details": ["PermitRootLogin not set correctly"],
      "remediation": ["PermitRootLogin no"]
    }
  ],
  "changes_applied": []
}
```

### HTML Report
The HTML report provides:
- Executive summary with visual statistics
- Color-coded status indicators (Pass/Fail/Warning)
- Detailed findings for each check
- Remediation recommendations
- List of changes applied (in harden mode)

## Rollback Procedure

### Automatic Rollback
```bash
sudo python3 hardening_automation.py rollback
```

### Manual Rollback (If Needed)

1. **Locate backups:**
   ```bash
   ls -la /var/backups/hardening/
   ```

2. **View manifest:**
   ```bash
   cat /var/backups/hardening/manifest.json
   ```

3. **Manual file restoration:**
   ```bash
   sudo cp /var/backups/hardening/sshd_config_20241230_103000.bak /etc/ssh/sshd_config
   sudo systemctl restart sshd
   ```

4. **Verify restoration:**
   ```bash
   sudo python3 hardening_automation.py audit
   ```

## Safety Features

1. **Pre-modification Backups**: All files are backed up before changes
2. **Manifest Tracking**: JSON manifest tracks all modifications
3. **Service Restart**: Automatically restarts affected services
4. **Root Check**: Requires root privileges to prevent partial modifications
5. **Timeout Protection**: Commands timeout after 30 seconds

## Common Scenarios

### First-Time Hardening
```bash
# 1. Run audit to see current state
sudo python3 hardening_automation.py audit

# 2. Review the HTML report
firefox compliance_report.html

# 3. Apply hardening
sudo python3 hardening_automation.py harden

# 4. Verify changes
sudo python3 hardening_automation.py audit
```

### Testing in Development
```bash
# 1. Apply hardening in test environment
sudo python3 hardening_automation.py harden

# 2. Test applications and services
# ... perform testing ...

# 3. If issues arise, rollback
sudo python3 hardening_automation.py rollback
```

### Regular Compliance Checks
```bash
# Schedule weekly audits via cron
sudo crontab -e

# Add this line for weekly Sunday audits at 2 AM:
0 2 * * 0 /usr/bin/python3 /opt/hardening_automation.py audit --json-report /var/reports/weekly_$(date +\%Y\%m\%d).json
```

## Troubleshooting

### SSH Connection Issues After Hardening

If you lose SSH access after hardening:

1. **Console Access**: Use physical console or VM console
2. **Rollback**: Run rollback command
3. **Check Settings**: Verify your SSH key is properly configured before disabling password auth

### Permission Denied Errors

```bash
# Ensure running as root
sudo -i
python3 hardening_automation.py audit
```

### Backup Directory Issues

```bash
# Create backup directory manually
sudo mkdir -p /var/backups/hardening
sudo chmod 700 /var/backups/hardening
```

### Service Restart Failures

```bash
# Check service status
sudo systemctl status sshd

# View logs
sudo journalctl -u sshd -n 50
```

## Extending the Tool

### Adding New Security Checks

```python
def check_custom_setting(self) -> Dict[str, Any]:
    """Custom security check"""
    check_result = {
        "id": "X.Y",
        "title": "Custom Check Title",
        "status": "PASS",
        "details": [],
        "remediation": []
    }
    
    # Implement your check logic
    # ...
    
    return check_result

# Add to run_audit() method:
checks = [
    # ... existing checks ...
    self.check_custom_setting()
]
```

## Best Practices

1. **Always Test First**: Run in development/staging before production
2. **Review Reports**: Examine audit reports before applying hardening
3. **Keep Backups**: Maintain backup directory separately
4. **Document Changes**: Keep logs of when hardening was applied
5. **Regular Audits**: Schedule periodic compliance checks
6. **SSH Keys**: Ensure SSH keys are configured before disabling password auth
7. **Firewall Rules**: Configure necessary firewall rules before enabling UFW

## Limitations

- Designed for Ubuntu 20.04 LTS (may work on other versions with modifications)
- Requires root privileges
- Some checks may need manual verification
- Does not cover all CIS benchmark items (focuses on Level 1 critical items)
- Assumes standard system configuration

## Security Considerations

- Store backup directory securely (contains sensitive config files)
- Review generated reports before sharing (may contain system information)
- Test rollback procedure in non-production environment first
- Ensure alternative access method before disabling SSH password auth
- Monitor logs after hardening for any service issues

## Support and Contribution

For issues, improvements, or additional checks:
1. Review the code and modify as needed
2. Test thoroughly in isolated environment
3. Document any modifications made
4. Keep backup of original script

## License

This tool is provided as-is for educational and security hardening purposes.

## Changelog

### Version 1.0
- Initial release
- CIS Level 1 benchmark checks for Ubuntu 20.04
- SSH hardening
- File permission checks
- Password policy validation
- Service configuration audit
- Firewall status check
- JSON and HTML reporting
- Backup and rollback functionality

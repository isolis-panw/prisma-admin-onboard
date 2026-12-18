#!/usr/bin/env python3
"""
Prisma Cloud Administrative Onboarding Automation
Palo Alto Networks Professional Services

Completes administrative onboarding for technically onboarded cloud accounts:
1. Adds Cloud-id to Prisma Account Group (creates group if missing)
2. Creates/updates scoped Prisma User Role (Account Group Read Only)
3. Provisions/updates Primary Owner & POC users and assigns role
4. Creates/updates Alert Rule with instant email notifications
"""

import os
import sys
import time
import re
import logging
import argparse
from datetime import datetime
from typing import List, Dict, Tuple
import pandas as pd
import requests
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(f"prisma_admin_onboard_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")
    ]
)
logger = logging.getLogger("PrismaAdminOnboarder")

def parse_name_from_email(email: str) -> Tuple[str, str]:
    """Extracts (first_name, last_name) from email address (e.g. SridharKrishna.Rao@...)."""
    if not isinstance(email, str) or "@" not in email:
        return "Admin", "User"
    local = email.split("@")[0]
    parts = re.split(r"[._]", local)
    if len(parts) >= 2:
        return parts[0].capitalize(), parts[1].capitalize()
    return local.capitalize(), "Admin"

class PrismaAdminClient:
    def __init__(self, api_url: str, access_key: str, secret_key: str):
        self.api_url = api_url.rstrip("/")
        self.access_key = access_key
        self.secret_key = secret_key
        self.token = None
        self.token_expiry = 0

        # In-memory caches for fast lookup and idempotency
        self.account_groups = {}    # name -> {"id": ..., "accountIds": [...]}
        self.user_roles = {}        # name -> {"id": ..., "accountGroupIds": [...]}
        self.users = {}             # email/username -> {"email": ..., "roleIds": [...]}
        self.alert_rules = {}       # name -> {"id": ..., ...}

    def authenticate(self):
        """Authenticates to Prisma Cloud and retrieves a 10-minute JWT token."""
        url = f"{self.api_url}/login"
        payload = {"username": self.access_key, "password": self.secret_key}
        headers = {"Content-Type": "application/json"}

        resp = requests.post(url, json=payload, headers=headers, timeout=30)
        resp.raise_for_status()
        self.token = resp.json().get("token")
        # Token valid for 10 min; refresh after 8 min (480s)
        self.token_expiry = time.time() + 480
        logger.info("Authenticated successfully to Prisma Cloud API.")

    def get_headers(self) -> dict:
        """Returns request headers, refreshing token if near expiration."""
        if not self.token or time.time() >= self.token_expiry:
            logger.info("Token expired. Re-authenticating...")
            self.authenticate()
        return {
            "x-redlock-auth": self.token,
            "Content-Type": "application/json",
            "Accept": "application/json"
        }

    # =========================================================================
    # 1. ACCOUNT GROUPS (/cloud/group)
    # =========================================================================
    def load_account_groups(self):
        """Loads all existing account groups and their member account IDs."""
        url = f"{self.api_url}/cloud/group"
        resp = requests.get(url, headers=self.get_headers(), timeout=30)
        resp.raise_for_status()
        for g in resp.json():
            name = g.get("name", "").strip()
            self.account_groups[name] = {
                "id": g.get("id"),
                "accountIds": g.get("accountIds", []) or []
            }
        logger.info(f"Loaded {len(self.account_groups)} Account Groups.")

    def ensure_account_in_group(self, group_name: str, cloud_id: str, dry_run: bool = False) -> str:
        """Adds cloud_id to group_name; creates the group if it doesn't exist."""
        group_name = group_name.strip()
        cloud_id = cloud_id.strip()

        if group_name in self.account_groups:
            group_info = self.account_groups[group_name]
            group_id = group_info["id"]
            current_accounts = set(group_info["accountIds"])

            if cloud_id in current_accounts:
                logger.info(f"Account {cloud_id} already in AG '{group_name}'.")
                return group_id

            # Append and update
            current_accounts.add(cloud_id)
            if not dry_run:
                url = f"{self.api_url}/cloud/group/{group_id}"
                payload = {
                    "name": group_name,
                    "description": f"Managed group for {group_name}",
                    "accountIds": list(current_accounts)
                }
                resp = requests.put(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                group_info["accountIds"] = list(current_accounts)
                logger.info(f"Updated AG '{group_name}' to include account {cloud_id}.")
            else:
                logger.info(f"[DRY-RUN] Would update AG '{group_name}' with account {cloud_id}.")
            return group_id
        else:
            # Create new Account Group
            if not dry_run:
                url = f"{self.api_url}/cloud/group"
                payload = {
                    "name": group_name,
                    "description": f"Administrative onboarding for {group_name}",
                    "accountIds": [cloud_id]
                }
                resp = requests.post(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                new_g = resp.json()
                group_id = new_g.get("id")
                self.account_groups[group_name] = {"id": group_id, "accountIds": [cloud_id]}
                logger.info(f"Created new AG '{group_name}' (ID: {group_id}) with account {cloud_id}.")
                return group_id
            else:
                logger.info(f"[DRY-RUN] Would create AG '{group_name}' with account {cloud_id}.")
                return "dry-run-group-id"

    # =========================================================================
    # 2. USER ROLES (/user/role)
    # =========================================================================
    def load_user_roles(self):
        """Loads all existing user roles."""
        url = f"{self.api_url}/user/role"
        resp = requests.get(url, headers=self.get_headers(), timeout=30)
        resp.raise_for_status()
        for r in resp.json():
            name = r.get("name", "").strip()
            self.user_roles[name] = {
                "id": r.get("id"),
                "accountGroupIds": r.get("accountGroupIds", []) or []
            }
        logger.info(f"Loaded {len(self.user_roles)} User Roles.")

    def ensure_user_role(self, role_name: str, group_id: str, dry_run: bool = False) -> str:
        """Creates or updates a scoped 'Account Group Read Only' user role."""
        role_name = role_name.strip()

        if role_name in self.user_roles:
            role_info = self.user_roles[role_name]
            role_id = role_info["id"]
            current_groups = set(role_info["accountGroupIds"])

            if group_id in current_groups:
                logger.info(f"Role '{role_name}' already scoped to AG ID {group_id}.")
                return role_id

            current_groups.add(group_id)
            if not dry_run:
                url = f"{self.api_url}/user/role/{role_id}"
                payload = {
                    "name": role_name,
                    "description": f"Read-only role for {role_name}",
                    "roleType": "Account Group Read Only",
                    "accountGroupIds": list(current_groups),
                    "restrictDismissalAccess": True
                }
                resp = requests.put(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                role_info["accountGroupIds"] = list(current_groups)
                logger.info(f"Updated Role '{role_name}' with AG ID {group_id}.")
            else:
                logger.info(f"[DRY-RUN] Would update Role '{role_name}' with AG ID {group_id}.")
            return role_id
        else:
            # Create new role
            if not dry_run:
                url = f"{self.api_url}/user/role"
                payload = {
                    "name": role_name,
                    "description": f"Read-only role for {role_name}",
                    "roleType": "Account Group Read Only",
                    "accountGroupIds": [group_id],
                    "restrictDismissalAccess": True
                }
                resp = requests.post(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                new_role = resp.json()
                role_id = new_role.get("id")
                self.user_roles[role_name] = {"id": role_id, "accountGroupIds": [group_id]}
                logger.info(f"Created Role '{role_name}' (ID: {role_id}) mapped to AG {group_id}.")
                return role_id
            else:
                logger.info(f"[DRY-RUN] Would create Role '{role_name}' mapped to AG {group_id}.")
                return "dry-run-role-id"

    # =========================================================================
    # 3. USERS (/v3/user)
    # =========================================================================
    def load_users(self):
        """Loads all existing user profiles."""
        url = f"{self.api_url}/v3/user"
        resp = requests.get(url, headers=self.get_headers(), timeout=30)
        resp.raise_for_status()
        for u in resp.json():
            email = u.get("email", "").strip().lower()
            if email:
                self.users[email] = {
                    "email": email,
                    "username": u.get("username", email),
                    "roleIds": u.get("roleIds", []) or []
                }
        logger.info(f"Loaded {len(self.users)} Users.")

    def ensure_user_has_role(self, email: str, role_id: str, dry_run: bool = False):
        """Creates user if not present, and ensures role_id is in user's role list."""
        email_clean = email.strip().lower()
        fn, ln = parse_name_from_email(email)

        if email_clean in self.users:
            u_info = self.users[email_clean]
            current_roles = set(u_info["roleIds"])

            if role_id in current_roles:
                logger.info(f"User {email_clean} already assigned Role {role_id}.")
                return

            current_roles.add(role_id)
            if not dry_run:
                url = f"{self.api_url}/v3/user/{u_info['username']}"
                payload = {
                    "email": email_clean,
                    "firstName": fn,
                    "lastName": ln,
                    "roleIds": list(current_roles),
                    "defaultRoleId": role_id,
                    "timeZone": "America/New_York"
                }
                resp = requests.put(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                u_info["roleIds"] = list(current_roles)
                logger.info(f"Assigned Role {role_id} to existing User {email_clean}.")
            else:
                logger.info(f"[DRY-RUN] Would assign Role {role_id} to User {email_clean}.")
        else:
            # Create user
            if not dry_run:
                url = f"{self.api_url}/v3/user"
                payload = {
                    "email": email_clean,
                    "firstName": fn,
                    "lastName": ln,
                    "roleIds": [role_id],
                    "defaultRoleId": role_id,
                    "timeZone": "America/New_York"
                }
                resp = requests.post(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                self.users[email_clean] = {
                    "email": email_clean,
                    "username": email_clean,
                    "roleIds": [role_id]
                }
                logger.info(f"Created new User {email_clean} with Role {role_id}.")
            else:
                logger.info(f"[DRY-RUN] Would create User {email_clean} with Role {role_id}.")

    # =========================================================================
    # 4. ALERT RULES (/alert/rule)
    # =========================================================================
    def load_alert_rules(self):
        """Loads all existing alert rules."""
        url = f"{self.api_url}/v2/alert/rule"
        resp = requests.get(url, headers=self.get_headers(), timeout=30)
        resp.raise_for_status()
        for r in resp.json():
            name = r.get("name", "").strip()
            self.alert_rules[name] = r.get("id")
        logger.info(f"Loaded {len(self.alert_rules)} Alert Rules.")

    def ensure_alert_rule(self, rule_name: str, group_id: str, recipients: List[str], dry_run: bool = False):
        """Creates or updates an instant notification alert rule scoped to group_id."""
        rule_name = rule_name.strip()

        notification_config = [{
            "type": "email",
            "enabled": True,
            "frequency": "as_it_happens",
            "recipients": recipients,
            "detailedReport": False,
            "includeRemediation": False
        }]

        payload = {
            "name": rule_name,
            "description": f"CSBaseline alert rule for group {group_id}",
            "enabled": True,
            "allowAutoRemediate": False,
            "scanAll": True,
            "policies": [],
            "policyLabels": [],
            "notifyOnOpen": True,
            "notifyOnDismissed": False,
            "notifyOnResolved": False,
            "notifyOnSnoozed": False,
            "target": {
                "accountGroups": [group_id],
                "excludedAccounts": [],
                "regions": [],
                "tags": []
            },
            "alertRuleNotificationConfig": notification_config
        }

        if rule_name in self.alert_rules:
            rule_id = self.alert_rules[rule_name]
            if not dry_run:
                url = f"{self.api_url}/alert/rule/{rule_id}"
                resp = requests.put(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                logger.info(f"Updated existing Alert Rule '{rule_name}' (ID: {rule_id}).")
            else:
                logger.info(f"[DRY-RUN] Would update Alert Rule '{rule_name}' with recipients {recipients}.")
        else:
            if not dry_run:
                url = f"{self.api_url}/alert/rule"
                resp = requests.post(url, json=payload, headers=self.get_headers(), timeout=30)
                resp.raise_for_status()
                new_rule = resp.json()
                self.alert_rules[rule_name] = new_rule.get("id")
                logger.info(f"Created new Alert Rule '{rule_name}' with recipients {recipients}.")
            else:
                logger.info(f"[DRY-RUN] Would create Alert Rule '{rule_name}' with recipients {recipients}.")

def process_admin_onboarding(file_path: str, client: PrismaAdminClient, dry_run: bool = False, output_path: str = None):
    """Iterates through csp_onboard.xlsx and performs the complete admin onboarding."""
    logger.info(f"Loading input file: {file_path}")
    df = pd.read_excel(file_path, dtype=str)
    df.columns = df.columns.str.strip()

    audit_records = []
    total = len(df)

    for idx, row in df.iterrows():
        row_num = idx + 2
        cloud_id = str(row.get("Cloud-id", "")).strip()
        account_name = str(row.get("Cloud-account-Name", "")).strip()
        ag_name = str(row.get("Prisma AG", "")).strip()
        role_name = str(row.get("Prisma User Role", "")).strip()
        alert_rule_name = str(row.get("Alert Rule", "")).strip()
        primary_owner = str(row.get("Primary Owner / Admin", "")).strip()
        additional_poc = str(row.get("Additional POC", "")).strip()

        logger.info(f"\n[{idx+1}/{total}] Processing Row {row_num}: {account_name} ({cloud_id})")

        recipients = [primary_owner]
        if additional_poc and additional_poc.lower() not in ["nan", "none", ""]:
            recipients.append(additional_poc)

        status_ag = "FAILED"
        status_role = "FAILED"
        status_user = "FAILED"
        status_rule = "FAILED"
        error_msg = ""

        try:
            # 1. Account Group
            group_id = client.ensure_account_in_group(ag_name, cloud_id, dry_run=dry_run)
            status_ag = "SUCCESS"

            # 2. User Role
            role_id = client.ensure_user_role(role_name, group_id, dry_run=dry_run)
            status_role = "SUCCESS"

            # 3. Users (Primary Owner + POC)
            for r_email in recipients:
                client.ensure_user_has_role(r_email, role_id, dry_run=dry_run)
            status_user = "SUCCESS"

            # 4. Alert Rule
            client.ensure_alert_rule(alert_rule_name, group_id, recipients, dry_run=dry_run)
            status_rule = "SUCCESS"

        except Exception as e:
            logger.error(f"Error on Row {row_num}: {e}")
            error_msg = str(e)[:250]

        audit_records.append({
            "Admin_AG_Status": status_ag,
            "Admin_Role_Status": status_role,
            "Admin_User_Status": status_user,
            "Admin_AlertRule_Status": status_rule,
            "Admin_Overall_Status": "SUCCESS" if (status_ag == "SUCCESS" and status_role == "SUCCESS" and status_user == "SUCCESS" and status_rule == "SUCCESS") else "FAILED",
            "Admin_Error_Details": error_msg
        })

        time.sleep(0.3)  # Rate-limit safety

    # Save output report
    audit_df = pd.DataFrame(audit_records)
    out_df = pd.concat([df, audit_df], axis=1)
    out_df["Execution_Timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not output_path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = f"admin_onboarding_results_{ts}.xlsx"

    out_df.to_excel(output_path, index=False)
    logger.info(f"\nCompleted Administrative Onboarding. Results written to: {output_path}")

def main():
    parser = argparse.ArgumentParser(description="Prisma Cloud Administrative Onboarding Automation")
    parser.add_argument("--file", "-f", default="csp_onboard.xlsx", help="Path to csp_onboard.xlsx")
    parser.add_argument("--dry-run", action="store_true", help="Simulate all operations without making API changes")
    parser.add_argument("--output", "-o", help="Custom path for output Excel results")
    args = parser.parse_args()

    api_url = os.getenv("PRISMA_API_URL")
    access_key = os.getenv("PRISMA_ACCESS_KEY")
    secret_key = os.getenv("PRISMA_SECRET_KEY")

    if not api_url or not access_key or not secret_key:
        logger.error("Missing PRISMA_API_URL, PRISMA_ACCESS_KEY, or PRISMA_SECRET_KEY in environment/.env.")
        sys.exit(1)

    client = PrismaAdminClient(api_url, access_key, secret_key)
    client.authenticate()
    client.load_account_groups()
    client.load_user_roles()
    client.load_users()
    client.load_alert_rules()

    process_admin_onboarding(args.file, client, dry_run=args.dry_run, output_path=args.output)

if __name__ == "__main__":
    main()

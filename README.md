---
glean_provenance: {"generation_id":"e76a6dca337f4d3ba9d24914427bbf25.1","generated_at":"2026-12-18T19:29:30Z","model":"Glean Assistant 570.180"}
---
# Prisma Cloud Administrative Onboarding Automation

A production-ready Python automation tool for Palo Alto Networks Professional Services and Cloud Security teams to complete bulk administrative onboarding for cloud accounts already technically connected to Prisma Cloud.

## Overview

When cloud accounts (AWS accounts, Azure subscriptions, GCP projects) are onboarded at scale via Organization or Tenant-level integrations, they become technically connected, but often lack the necessary governance configurations.

This script automates the administrative onboarding lifecycle by ingesting an Excel workbook and orchestrating four core Prisma Cloud CSPM configurations:

* **Account Group Management**: Ensures the target Prisma Account Group exists and adds the cloud account ID (`Cloud-id`) to the group.
* **Role-Based Access Control (RBAC)**: Creates or updates a scoped `Account Group Read Only` user role restricted to that Account Group.
* **User Lifecycle &amp; Role Assignment**: Provisions or updates user profiles for the Primary Owner/Admin and Additional POCs, assigning them the newly scoped read-only role.
* **Alert Rules &amp; Instant Notifications**: Creates or updates targeted Alert Rules scoped strictly to the Account Group, dispatching instant email notifications to the designated owners.

## Repository Structure

```text
.
├── prisma_admin_onboard.py   # Main automation script
├── requirements.txt          # Python dependencies
├── .env.example              # Template for Prisma Cloud API credentials
├── .gitignore                # Git ignore rules for virtualenvs, logs, and secrets
├── README.md                 # Project documentation
└── csp_onboard.xlsx          # Customer input spreadsheet (example template)
```

## Prerequisites

* Python 3.9 or higher
* Network reachability to your Prisma Cloud API endpoint
* A Prisma Cloud user with **System Admin** privileges to generate API Access Keys

## Installation

1. Clone this repository to your local environment:

```bash
git clone https://github.com/<your-org-or-username>/prisma-admin-onboard.git
cd prisma-admin-onboard
```

2. Create and activate a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
# On Windows:
# .venv\Scripts\activate
```

3. Install required dependencies:

```bash
pip install -r requirements.txt
```

## Configuration

Copy the example environment file and populate your Prisma Cloud tenant details:

```bash
cp .env.example .env
```

Edit `.env` with your preferred editor:

```ini
PRISMA_API_URL=https://api.prismacloud.io
PRISMA_ACCESS_KEY=your_access_key_id
PRISMA_SECRET_KEY=your_secret_key
```

### Locating Your Credentials

* **API URL**: Corresponds to your tenant login URL cluster (for instance, `app2.prismacloud.io` maps to `https://api2.prismacloud.io`).
* **Access Key ID &amp; Secret Key**: In the Prisma Cloud console, navigate to **Settings &gt; Access Keys &gt; Add Access Key**.

## Input File Specification

The automation expects an Excel spreadsheet (`.xlsx`) containing at minimum the following columns:

* **`Cloud-id`**: The cloud account identifier (such as Azure Subscription ID GUID, AWS Account ID, or GCP Project ID).
* **`Cloud-account-Name`**: Human-readable display name for logging and tracking.
* **`Prisma AG`**: Target Account Group name to assign the account to.
* **`Prisma User Role`**: Scoped read-only role name to create and assign.
* **`Alert Rule`**: Name of the instant notification alert rule to create.
* **`Primary Owner / Admin`**: Primary email recipient and user to assign role to.
* **`Additional POC`**: (Optional) Secondary email address for notifications.

## Usage

### 1. Validation and Dry-Run (Recommended)

Always run the script with the `--dry-run` flag prior to making live mutations. This validates column headers, checks API connectivity, and simulates configuration changes without writing to Prisma Cloud:

```bash
python prisma_admin_onboard.py --file csp_onboard.xlsx --dry-run
```

### 2. Live Execution

Execute administrative onboarding against your Prisma Cloud tenant:

```bash
python prisma_admin_onboard.py --file csp_onboard.xlsx
```

### Command Line Options

* `--file`, `-f`: Path to the input Excel file (default: `csp_onboard.xlsx`).
* `--dry-run`: Simulates operations without issuing write API requests.
* `--output`, `-o`: Custom path for the generated Excel audit report.

## Output and Auditing

Each run produces two audit deliverables:

1. **Structured Excel Audit Report (`admin_onboarding_results_<timestamp>.xlsx`)**: Appends status columns (`Admin_AG_Status`, `Admin_Role_Status`, `Admin_User_Status`, `Admin_AlertRule_Status`, `Admin_Overall_Status`, and `Admin_Error_Details`) directly beside the original input rows.
2. **Timestamped Execution Log (`prisma_admin_onboard_<timestamp>.log`)**: Captures complete API transaction logs and any HTTP error details.

## Security Best Practices

* Never commit `.env` or sensitive `.xlsx` files containing internal employee details to version control.
* Use least-privilege service accounts where possible.
* Token lifecycles are handled automatically; the script refreshes authentication tokens prior to the 10-minute Prisma Cloud expiration window.

*Co-authored with AI from Glean · gen:e76a6dca337f4d3ba9d24914427bbf25.1 · 2026-12-18T19:29:30Z*
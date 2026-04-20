# RBAC Policy Analyzer — Terminal CLI

Analyze RBAC policies for security violations using LLaMA via Ollama.
Runs entirely in your VS Code terminal. No API key, no browser needed.

---

## Setup

**1. Make sure Ollama is running with CORS enabled:**

Mac/Linux:
```bash
OLLAMA_ORIGINS=* ollama serve
```

Windows (PowerShell):
```powershell
$env:OLLAMA_ORIGINS="*"
ollama serve
```

**2. Make sure you have a model pulled:**
```bash
ollama pull llama3.1
```

**3. Install dependencies:**
```bash
npm install
```

**4. Run the analyzer:**
```bash
node analyze.js
```

---

## Usage

When you run it you'll be asked to pick a policy source:

```
[1] Basic sample       (5 roles, 2 users)
[2] Enterprise sample  (12 roles, 8 users)
[3] Load from file     (provide a path like ./mypolicy.rbac)
[4] Paste policy       (paste directly into terminal, type END when done)
```

---

## Use a different model

```bash
RBAC_MODEL=llama3.2 node analyze.js
RBAC_MODEL=mistral  node analyze.js
```

---

## Policy file format

```
ROLE Cashier {
    CAN process_payment
    CAN view_ledger
}

ROLE Auditor {
    CAN review_ledger
}

ROLE Manager INHERITS Auditor {
    CAN approve_refund
}

USER dave {
    ASSIGN Cashier
    ASSIGN Auditor
}

SOD_CONSTRAINT {
    Cashier, Auditor
}
```

---

## Output

- Verdict: BLOCKED / APPROVED WITH WARNINGS / APPROVED
- Risk score out of 100
- Each issue with severity, type, affected role/user, description, real-world harm
- Compliance flags (SOX, HIPAA, etc.)
- Complete corrected policy
- Option to save fixed policy to `policy_fixed.rbac`

# Loads the payer wallet's phrase from an env file (path in PEG_PAYER_ENV_FILE) into memory only. Nothing here prints it.
import os
def load():
    env = {}
    for line in open(os.environ["PEG_PAYER_ENV_FILE"]):
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1); env[k.strip()] = v.strip().strip('"').strip("'")
    return env["PAYER_MNEMONIC"], env["PAYER_EXPECTED_ADDRESS"]
def scrub(text, secret):
    return text.replace(secret, "<hidden>") if secret else text

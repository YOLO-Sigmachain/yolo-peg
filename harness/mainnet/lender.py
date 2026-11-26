# Loads the LENDER phrase from the c-bonds .env into memory only. Nothing here prints it.
import os
def load():
    env = {}
    for line in open("/home/cq/working-files/c-bonds/.env"):
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1); env[k.strip()] = v.strip().strip('"').strip("'")
    return env["LENDER_MNEMONIC"], env["LENDER_EXPECTED_ADDRESS"]
def scrub(text, secret):
    return text.replace(secret, "<hidden>") if secret else text

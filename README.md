# CSC154-Project
A python simulation for DNSSEC.


## Architecture:

### Client:
- Encrypt Function
- Decrypt Function
- Test functions locally before sending
- If message is invalid, refuse to load and print error

### Server:
- Separate thread for each client
- Listen for new tcp connections
- Only read routing fields
    - Type, to, and from
- Log every message
    - Should only see ciphertext
- Has malicious mode setting that alters message
    - flip single byte
    - Modify the header to have new recipient or message number
    - deliver the wrong message
    - resend an earlier valid message

### Messages:
- Cryptography
    - 
- Protocol

### Repository Structure
root/
|-- .git/
|-- src/
|   |-- modules/
|   |   |-- helpers.py
|   |   |-- key-setup.py
|   |   |-- send.py
|   |   |-- receive.py
|   |-- client.py
|   |-- server.py
|-- tests/
|   |-- TODO
|-- users/
|   |-- {name}/
|   |   |-- {name}-private.pem
|   |   |-- {name}-public.pem
|   |   |-- message-logs.txt
|-- .gitignore
|-- .pyproject.toml
|-- README.md
|-- sample-code.py

## Testing Methodology
- Connect multiple clients at once
- Verifiy that the server doesn't see information
- Use malicious mode and verify clients detect errors
- Setup scripts for launching environment and automatically creating clients

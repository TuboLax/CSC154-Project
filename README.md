# CSC154-Project
A python simulation for DNSSEC.

## Setup:
Run "pip install -e ." within the project root to install require modules if they are not already present. 


## Architecture:

### Client:
- view messages, send requests, see online users
- loop in terminal for user input
- separate thread for receiving messages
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

### Repository Structure
root/
|-- .git/
|-- src/
|   |-- client.py
|   |-- server.py
|   |-- shared_functions.py
|-- tests/
|   |-- TODO
|-- users/
|   |-- {name}/
|   |   |-- {name}_private.pem
|   |   |-- {name}_public.pem
|   |   |-- message_logs.txt
|-- .gitignore
|-- .pyproject.toml
|-- README.md
|-- sample-code.py

## Testing Methodology
- Connect multiple clients at once
- Verifiy that the server doesn't see information
- Use malicious mode and verify clients detect errors
- Setup scripts for launching environment and automatically creating clients

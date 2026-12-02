# CSC154-Project
A python simulation for DNSSEC.

## Setup:
Run "pip install -e ." within the project root to install require modules if they are not already present. 

## Running:
Run "python -m src.client" or "python -m src.server" within the project root to launch client/server.
The --host and --port flags can be used to specify the network parameters.
The server has an additional --malicious flag used to start it in malicious mode.
Only one server instance should be run, unless a different port is being used.

## Repository Structure
```text
root/
├── .git/
├── logs/
│   └── server_relay.jsonl
├── src/
│   ├── client.py
│   ├── server.py
│   └── shared_functions.py
├── tests/
│   ├── Launch Scripts
│   │   ├── clients-layout.json
│   │   ├── clean.sh
│   │   ├── malicious1.sh
│   │   ├── malicious2.sh
│   │   ├── malicious3.sh
│   │   └── malicious4.sh
│   └── test_cryptography.py
├── users/
│   └── {name}/
│       ├── {name}_private.pem
│       └── {name}_public.pem
├── .gitignore
├── .pyproject.toml
├── README.md
└── sample-code.py
```

## Running test scripts:

### bash scripts
Functional on my CachyOS linux machine, but likely very distribution dependent (requires KDE).
The normal.sh script will launch one Konsole window with the server and client tabs.
The three clients will automatically sign in and wait for input.
The four malicious scripts will launch the server in malicious mode with its respective attack pattern activated.
The clean.sh script deletes the user directory. Only launched when running the tests.

### test_cryptography.py
This test was used to make sure I had properly implemented the cryptography before constructing the client and server.
Run it with "python -m tests.test_cryptography"
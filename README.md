# its450-ssrf-project
This repository contains the demonstration files I created with Claude that I used for my ITS450 project on Server-Side Request Forgeries in Application & API Security.

## How It Works
![SSRF flow diagram](images/ssrf-flow-diagram.png)

The attacker types a URL into the link preview. The web server fetches it from the internal server, which trusts the web server, and shows the secrets back in the preview. A direct request from the attacker to the internal server is blocked.

## Requirements
- Python 3

## How to Run It
1. Clone the repo.
2. Open a terminal in the repo's directory.
3. Start the server:
   Windows
   ```
   python server.py
   ```
   Linux / MacOS
   ```
   python3 server.py
   ```
4. Open http://localhost:8080 in a browser.
5. Try the demo out.
6. Press Ctrl + C in the terminal to stop the server.

"""Download the OpenSSH sample log from Loghub (https://github.com/logpai/loghub).

Run from the project folder:  python -m src.download_data
"""
from pathlib import Path
from urllib.request import urlretrieve

URL = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
DEST = Path("data") / "OpenSSH_2k.log"


def main():
    if DEST.exists():
        print(f"{DEST} already exists, skipping download.")
        return
    DEST.parent.mkdir(exist_ok=True)
    print(f"Downloading {URL} ...")
    urlretrieve(URL, DEST)
    lines = DEST.read_text(encoding="utf-8").splitlines()
    print(f"Saved {len(lines)} lines to {DEST}")


if __name__ == "__main__":
    main()

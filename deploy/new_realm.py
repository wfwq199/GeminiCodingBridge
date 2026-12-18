"""Create local secrets for a NEW personal realm. Never modifies a running IdP."""
import argparse
import json
import os
from pathlib import Path

from deploy.public import realm
from gcb.config import Settings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("private_dir", type=Path)
    parser.add_argument("--enable-development", action="store_true",
                        help="Grant the single owner project write and isolated execution permissions")
    args = parser.parse_args()
    config = Settings.load(args.config)
    if (config.tool_profile != "linux_development" or config.introspection_client_id != config.resource_url
            or len(config.allowed_client_ids) != 1):
        parser.error("Expected the cloud example layout with a single login client")
    name = config.issuer_url.rsplit("/", 1)[-1]
    if name == "master" or not name.replace("-", "").replace("_", "").isalnum():
        parser.error("Choose a dedicated realm name")
    keys = realm.new_identity()
    data = realm.representation(keys, resource=config.resource_url, name=name,
                                client=config.allowed_client_ids[0], development=args.enable_development)
    os.umask(0o077)
    dest = args.private_dir
    dest.mkdir(mode=0o700)
    (dest / f"{name}-realm.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    for item in ("introspection", "subject", "client_secret", "password"):
        (dest / item).write_text(keys[item], encoding="ascii")
    print("Created private import files. Set allowed_subject from the subject file before startup.")


if __name__ == "__main__":
    main()

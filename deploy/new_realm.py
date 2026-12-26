"""Create local secrets for a NEW personal realm. Never modifies a running IdP."""
import argparse
import json
import os
from pathlib import Path

from deploy.public import realm
from gcb.config import DNS_NAME, Settings


def write_new(path, content):
    with open(path, "x", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("private_dir", type=Path)
    parser.add_argument("--output-config", type=Path, help="Write a new controller config using the example subject placeholder")
    parser.add_argument("--host", help="Replace bridge.example.org when generating a controller config")
    parser.add_argument("--callback", help="Exact verified Google callback URI for this app")
    parser.add_argument("--enable-development", action="store_true",
                        help="Grant the single owner project write and isolated execution permissions")
    args = parser.parse_args()
    if args.host is not None and (not args.output_config or not DNS_NAME.fullmatch(args.host)):
        parser.error("--host requires a bare DNS name and --output-config")
    if args.output_config and (args.output_config.exists() or not args.output_config.parent.is_dir()):
        parser.error("Choose a new config path in an existing directory")
    keys = realm.new_identity()
    template = args.config.read_text(encoding="utf-8")
    if args.output_config:
        template = template.replace("00000000-0000-4000-8000-000000000001", keys["subject"])
        if args.host:
            template = template.replace("bridge.example.org", args.host)
    config = Settings.from_toml(args.output_config or args.config, template)
    if args.output_config and config.allowed_subject != keys["subject"]:
        parser.error("Use the example allowed_subject placeholder for a new config")
    if args.host and config.resource_url != f"https://{args.host}/mcp":
        parser.error("Use the example host placeholder or supply your own completed template without --host")
    if config.tool_profile != "linux_development" or config.introspection_client_id != config.resource_url:
        parser.error("Expected the cloud example layout with a single login client")
    name = config.issuer_url.rsplit("/", 1)[-1]
    if name == "master" or not name.replace("-", "").replace("_", "").isalnum():
        parser.error("Choose a dedicated realm name")
    try:
        data = realm.representation(keys, resource=config.resource_url, name=name, client=config.allowed_client_ids[0],
                                    development=args.enable_development, callback=args.callback)
    except ValueError as exc:
        parser.error(str(exc))
    dest = args.private_dir
    dest.mkdir(mode=0o700)
    write_new(dest / f"{name}-realm.json", json.dumps(data, indent=2))
    for item in ("introspection", "subject", "client_secret", "password"):
        write_new(dest / item, keys[item])
    if args.output_config:
        write_new(args.output_config, template)
        print("Created a new controller configuration and separate private import files.")
    else:
        print("Created private import files. Set allowed_subject from the subject file before startup.")


if __name__ == "__main__":
    main()

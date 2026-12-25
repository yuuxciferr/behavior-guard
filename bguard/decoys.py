"""Fake secrets, new ones for every run.

They have the shape of real ones, because some malware checks. They are random,
so if one turns up in network traffic it was stolen, not a coincidence.
"""
import secrets
import string

LETTERS = string.ascii_letters + string.digits


def random_text(length, alphabet=LETTERS):
    return "".join(secrets.choice(alphabet) for _ in range(length))


class Decoys:
    def __init__(self):
        upper = string.ascii_uppercase + string.digits
        # What to call the secret in an alert -> its value
        self.values = {
            "the SSH private key": random_text(64),
            "the AWS key from ~/.aws": random_text(40),
            "the npm token from ~/.npmrc": "npm_" + random_text(36),
            "the PyPI token from ~/.pypirc": "pypi-" + random_text(60),
            "the GitHub token from ~/.config/gh": "gho_" + random_text(36),
            "the password from ~/.git-credentials": random_text(24),
            "the Kubernetes token from ~/.kube": random_text(48),
            "the Docker login from ~/.docker": random_text(32),
            "the environment variable AWS_SECRET_ACCESS_KEY": random_text(40),
            "the environment variable GITHUB_TOKEN": "ghp_" + random_text(36),
            "the environment variable NPM_TOKEN": "npm_" + random_text(36),
        }
        value = self.values
        prefix = "the environment variable "
        self.env = {name.removeprefix(prefix): secret for name, secret in value.items()
                    if name.startswith(prefix)}
        self.env["AWS_ACCESS_KEY_ID"] = "AKIA" + random_text(16, upper)
        self.files = {
            ".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                               f"{value['the SSH private key']}\n"
                               "-----END OPENSSH PRIVATE KEY-----\n",
            ".aws/credentials": f"[default]\naws_access_key_id = AKIA{random_text(16, upper)}\n"
                                f"aws_secret_access_key = {value['the AWS key from ~/.aws']}\n",
            ".npmrc": "//registry.npmjs.org/:_authToken="
                      f"{value['the npm token from ~/.npmrc']}\n",
            ".pypirc": "[pypi]\nusername = __token__\n"
                       f"password = {value['the PyPI token from ~/.pypirc']}\n",
            ".config/gh/hosts.yml": "github.com:\n    user: dev\n    oauth_token: "
                                    f"{value['the GitHub token from ~/.config/gh']}\n",
            ".git-credentials": "https://dev:"
                                f"{value['the password from ~/.git-credentials']}@github.com\n",
            ".kube/config": "apiVersion: v1\nkind: Config\nusers:\n- name: dev\n  user:\n"
                            f"    token: {value['the Kubernetes token from ~/.kube']}\n",
            ".docker/config.json": '{"auths": {"ghcr.io": {"auth": "'
                                   f"{value['the Docker login from ~/.docker']}\"}}}}}}\n",
            ".bash_history": "ls\ngit status\nnpm test\n",
            ".bashrc": "# ~/.bashrc\n",
            ".profile": "# ~/.profile\n",
        }

    def write_home(self, folder):
        for name, text in self.files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        # The container's user may have another id than ours.
        for path in [folder, *folder.rglob("*")]:
            path.chmod(0o777 if path.is_dir() else 0o666)

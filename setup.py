from setuptools import setup, find_packages

setup(
    name="secret-scanner",
    version="1.0.0",
    description="Detects accidentally exposed API keys, passwords, tokens and credentials in files and git repositories.",
    packages=find_packages(exclude=["tests"]),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "secret-scan=secret_scanner.cli:main",
        ],
    },
)

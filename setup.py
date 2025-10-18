#!/usr/bin/env python3
"""
AWS Compliance Collector Setup
"""

from setuptools import setup, find_packages
import os

# Read the README file
with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

# Read requirements
with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="aws-compliance-collector",
    version="1.0.0",
    author="AWS Compliance Team",
    author_email="compliance@example.com",
    description="AWS Compliance Collector with ML Integration - 252 FedRAMP controls coverage",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/tanmaymodii/aws-compliance-collector",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: System :: Monitoring",
        "Topic :: System :: Systems Administration",
    ],
    python_requires=">=3.7",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=6.0",
            "pytest-cov>=2.0",
            "flake8>=3.8",
            "black>=21.0",
            "isort>=5.0",
            "mypy>=0.800",
            "bandit>=1.6",
        ],
    },
    entry_points={
        "console_scripts": [
            "aws-compliance=aws_live.cli:main",
        ],
    },
    include_package_data=True,
    package_data={
        "aws_live": [
            "registry_final.yaml",
            "config.yaml",
            "controls/*.jmespath",
        ],
    },
    keywords="aws compliance fedramp security monitoring ml integration",
    project_urls={
        "Bug Reports": "https://github.com/tanmaymodii/aws-compliance-collector/issues",
        "Source": "https://github.com/tanmaymodii/aws-compliance-collector",
        "Documentation": "https://github.com/tanmaymodii/aws-compliance-collector#readme",
    },
)

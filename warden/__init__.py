"""
Warden — AI-assisted configuration & code security auditor.

Warden walks a codebase or configuration tree, runs a set of deterministic
static checks, and layers a Groq-LLM-powered contextual review on top to
flag security misconfigurations, insecure defaults, and risky patterns.

It does not generate exploits or send payloads against live systems — it
is strictly a *passive* auditor of source and configuration files.
"""

__version__ = "0.1.0"
__author__ = "Prajyot"

"""
PhishGuard RAG - Knowledge Base Builder
Run this script once to index all threat intelligence into ChromaDB.
"""

import os
import sys

# Ensure imports resolve
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.knowledge_base import KnowledgeBase


def main():
    print("=" * 70)
    print("📚  PhishGuard RAG — Knowledge Base Builder")
    print("=" * 70)

    force = "--force" in sys.argv or "-f" in sys.argv

    kb = KnowledgeBase()
    kb.build(force_rebuild=force)

    print(f"\n✅ Knowledge base contains {kb.count()} entries.")
    print("   Run `python app.py` to start the web application.\n")


if __name__ == "__main__":
    main()

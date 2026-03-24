"""
PhishGuard RAG - Knowledge Base Manager
Builds and queries a ChromaDB vector database of phishing threat intelligence.
"""

import os
import chromadb
from chromadb.utils import embedding_functions
from typing import List, Dict
from tqdm import tqdm

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import config as cfg
from src.threat_intelligence import get_threat_intelligence


class KnowledgeBase:
    """Manages the ChromaDB-backed threat intelligence knowledge base."""

    def __init__(self, persist_dir: str = None, model_name: str = None):
        self.persist_dir = persist_dir or cfg.CHROMA_PERSIST_DIR
        self.model_name = model_name or cfg.EMBEDDING_MODEL
        self._client = None
        self._collection = None
        self._ef = None

    # ─── LAZY INIT ────────────────────────────────────────────────────────

    def _get_ef(self):
        if self._ef is None:
            self._ef = embedding_functions.SentenceTransformerEmbeddingFunction(
                model_name=self.model_name
            )
        return self._ef

    def _get_client(self):
        if self._client is None:
            os.makedirs(self.persist_dir, exist_ok=True)
            self._client = chromadb.PersistentClient(path=self.persist_dir)
        return self._client

    def _get_collection(self):
        if self._collection is None:
            client = self._get_client()
            self._collection = client.get_or_create_collection(
                name=cfg.COLLECTION_NAME,
                embedding_function=self._get_ef(),
                metadata={"hnsw:space": "cosine"},
            )
        return self._collection

    # ─── BUILD ────────────────────────────────────────────────────────────

    def build(self, force_rebuild: bool = False):
        """
        Build the knowledge base from threat intelligence data.
        Skips if already built unless force_rebuild=True.
        """
        collection = self._get_collection()

        if collection.count() > 0 and not force_rebuild:
            print(f"✅ Knowledge base already contains {collection.count()} entries. "
                  f"Use force_rebuild=True to re-index.")
            return

        # Clear existing
        if force_rebuild and collection.count() > 0:
            client = self._get_client()
            client.delete_collection(cfg.COLLECTION_NAME)
            self._collection = None
            collection = self._get_collection()

        entries = get_threat_intelligence()
        print(f"📚 Indexing {len(entries)} threat intelligence entries...")

        # Batch insert (ChromaDB is efficient with batches)
        ids = []
        documents = []
        metadatas = []

        for i, entry in enumerate(tqdm(entries, desc="Preparing")):
            ids.append(f"ti_{i:04d}")
            documents.append(entry["text"])
            metadatas.append({
                "category": entry["category"],
                "severity": entry["severity"],
                "tags": ",".join(entry.get("tags", [])),
            })

        # ChromaDB handles embedding internally via the embedding function
        batch_size = 50
        for start in tqdm(range(0, len(ids), batch_size), desc="Indexing"):
            end = min(start + batch_size, len(ids))
            collection.add(
                ids=ids[start:end],
                documents=documents[start:end],
                metadatas=metadatas[start:end],
            )

        print(f"✅ Knowledge base built: {collection.count()} entries indexed.")

    # ─── QUERY ────────────────────────────────────────────────────────────

    def query(self, text: str, top_k: int = None) -> List[Dict]:
        """
        Query the knowledge base for similar threat patterns.

        Args:
            text: URL or description to query
            top_k: Number of results to return

        Returns:
            List of dicts with: text, category, severity, tags, similarity
        """
        top_k = top_k or cfg.TOP_K_RESULTS
        collection = self._get_collection()

        if collection.count() == 0:
            return []

        results = collection.query(
            query_texts=[text],
            n_results=min(top_k, collection.count()),
            include=["documents", "metadatas", "distances"],
        )

        output = []
        for i in range(len(results["ids"][0])):
            # ChromaDB cosine distance: 0 = identical, 2 = opposite
            distance = results["distances"][0][i]
            similarity = 1.0 - (distance / 2.0)  # Convert to 0–1 similarity

            if similarity < cfg.MIN_SIMILARITY_THRESHOLD:
                continue

            output.append({
                "id": results["ids"][0][i],
                "text": results["documents"][0][i],
                "category": results["metadatas"][0][i].get("category", ""),
                "severity": results["metadatas"][0][i].get("severity", ""),
                "tags": results["metadatas"][0][i].get("tags", "").split(","),
                "similarity": round(similarity, 4),
            })

        return output

    def compute_retrieval_score(self, results: List[Dict]) -> float:
        """
        Compute an aggregate phishing suspicion score from retrieval results.
        Ignores results tagged as 'legitimate'.
        """
        if not results:
            return 0.0

        phishing_scores = []
        legitimate_scores = []

        for r in results:
            category = r.get("category", "")
            sim = r["similarity"]

            if category == "legitimate_pattern":
                legitimate_scores.append(sim)
            else:
                # Weight by severity
                severity_weight = {
                    "critical": 1.0,
                    "high": 0.85,
                    "medium": 0.65,
                    "low": 0.4,
                    "info": 0.2,
                }.get(r.get("severity", "medium"), 0.5)

                phishing_scores.append(sim * severity_weight)

        if not phishing_scores:
            return 0.0

        # Use top-3 weighted average
        top_scores = sorted(phishing_scores, reverse=True)[:3]
        phishing_signal = sum(top_scores) / len(top_scores)

        # Reduce score if strong legitimate matches exist
        if legitimate_scores:
            top_legit = max(legitimate_scores)
            if top_legit > 0.7:
                phishing_signal *= (1.0 - top_legit * 0.5)

        return min(max(phishing_signal, 0.0), 1.0)

    # ─── INFO ─────────────────────────────────────────────────────────────

    def count(self) -> int:
        return self._get_collection().count()

    def is_ready(self) -> bool:
        try:
            return self._get_collection().count() > 0
        except Exception:
            return False

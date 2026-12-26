import { describe, it, expect } from "vitest";
import type { CatalogTaxonomyBundle } from "../bindings";
import { MESSAGES } from "../i18n";
import {
  CATALOG_CATEGORY_TAXONOMY,
  mergeDynamicCatalogTaxonomy,
  resolveDynamicCategoryLabels,
} from "./templateTaxonomy";

describe("mergeDynamicCatalogTaxonomy & resolveDynamicCategoryLabels", () => {
  it("falls back cleanly to CATALOG_CATEGORY_TAXONOMY when offline or bundle is empty", () => {
    const groupsZh = mergeDynamicCatalogTaxonomy(null, "zh");
    const groupsEn = mergeDynamicCatalogTaxonomy({ categories: [], subcategories: [], tags: [] }, "en");

    expect(groupsZh.length).toBe(CATALOG_CATEGORY_TAXONOMY.length);
    expect(groupsEn.length).toBe(CATALOG_CATEGORY_TAXONOMY.length);

    const totalBaseSubs = CATALOG_CATEGORY_TAXONOMY.reduce(
      (sum, g) => sum + g.subcategories.length,
      0
    );
    const totalMergedSubs = groupsZh.reduce((sum, g) => sum + g.subcategories.length, 0);
    expect(totalMergedSubs).toBe(totalBaseSubs);

    const aiGroupZh = groupsZh.find((g) => g.id === "ai-agents");
    expect(aiGroupZh?.label).toBe(MESSAGES.zh.tplCatPrimaryAiAgents);
    const aiGroupEn = groupsEn.find((g) => g.id === "ai-agents");
    expect(aiGroupEn?.label).toBe(MESSAGES.en.tplCatPrimaryAiAgents);
  });

  it("applies dynamic L1/L2 renames, additions, reordering, and enabled=false exclusions", () => {
    const bundle: CatalogTaxonomyBundle = {
      categories: [
        {
          id: "ai-agents",
          label_zh: "AI Agents Pro ZH",
          label_en: "AI Agents Pro EN",
          sort_order: 2,
          enabled: true,
        },
        {
          id: "quantum-bio",
          label_zh: "Quantum Bio ZH",
          label_en: "Quantum Bio EN",
          sort_order: 1,
          enabled: true,
        },
        {
          id: "hardware-iot",
          label_zh: "Disabled Hardware",
          label_en: "Disabled Hardware",
          sort_order: 99,
          enabled: false,
        },
      ],
      subcategories: [
        {
          id: "rag",
          primary_id: "ai-agents",
          label_zh: "RAG Pipelines ZH",
          label_en: "RAG Pipelines EN",
          sort_order: 1,
          enabled: true,
        },
        {
          id: "protein-folding",
          primary_id: "quantum-bio",
          label_zh: "Protein Folding ZH",
          label_en: "Protein Folding EN",
          sort_order: 1,
          enabled: true,
        },
        {
          id: "llm-ops",
          primary_id: "ai-agents",
          label_zh: "Disabled LLM Ops",
          label_en: "Disabled LLM Ops",
          sort_order: 50,
          enabled: false,
        },
      ],
      tags: [],
    };

    const mergedEn = mergeDynamicCatalogTaxonomy(bundle, "en");
    const mergedZh = mergeDynamicCatalogTaxonomy(bundle, "zh");

    // Disabled L1 is removed
    expect(mergedEn.some((g) => g.id === "hardware-iot")).toBe(false);

    // Dynamic sort_order puts quantum-bio (1) before ai-agents (2)
    expect(mergedEn[0].id).toBe("quantum-bio");
    expect(mergedEn[0].label).toBe("Quantum Bio EN");
    expect(mergedZh[0].label).toBe("Quantum Bio ZH");

    expect(mergedEn[1].id).toBe("ai-agents");
    expect(mergedEn[1].label).toBe("AI Agents Pro EN");
    expect(mergedZh[1].label).toBe("AI Agents Pro ZH");

    // Newly added L2 appears under quantum-bio
    expect(mergedEn[0].subcategories.map((s) => s.id)).toContain("protein-folding");
    expect(mergedEn[0].subcategories[0].label).toBe("Protein Folding EN");

    // Renamed L2 appears first under ai-agents; disabled L2 is removed
    const aiSubsEn = mergedEn[1].subcategories;
    expect(aiSubsEn[0].id).toBe("rag");
    expect(aiSubsEn[0].label).toBe("RAG Pipelines EN");
    expect(aiSubsEn.some((s) => s.id === "llm-ops")).toBe(false);

    // resolveDynamicCategoryLabels resolves renamed & added entries without falling back to slugs
    const resolvedAdded = resolveDynamicCategoryLabels(
      "quantum-bio",
      "protein-folding",
      bundle,
      "en"
    );
    expect(resolvedAdded.primaryId).toBe("quantum-bio");
    expect(resolvedAdded.primaryLabel).toBe("Quantum Bio EN");
    expect(resolvedAdded.subId).toBe("protein-folding");
    expect(resolvedAdded.subLabel).toBe("Protein Folding EN");

    const resolvedRenamedZh = resolveDynamicCategoryLabels("ai-agents", "rag", bundle, "zh");
    expect(resolvedRenamedZh.primaryLabel).toBe("AI Agents Pro ZH");
    expect(resolvedRenamedZh.subLabel).toBe("RAG Pipelines ZH");
  });
});

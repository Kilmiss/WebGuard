import { GoogleGenAI } from '@google/genai';
import type { CheckItem } from './urlEngine.ts';
import type { TlsInspectionResult } from './tlsEngine.ts';
import type { DependencyAnalysisResult } from './dependencyEngine.ts';

export interface AiThreatInsight {
  available: boolean;
  summary: string;
  keyRisks: string[];
  recommendations: string[];
  explainabilityNote: string;
  error?: string;
}

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
});

export async function generateAiThreatInsight(params: {
  url: string;
  score: number;
  classification: string;
  checks: CheckItem[];
  tls: TlsInspectionResult;
  deps: DependencyAnalysisResult;
}): Promise<AiThreatInsight> {
  if (!process.env.GEMINI_API_KEY?.trim()) {
    return {
      available: false,
      summary: 'AI-assisted threat explanation is unavailable because GEMINI_API_KEY is not configured.',
      keyRisks: [],
      recommendations: ['Verify all technical check findings above before proceeding.'],
      explainabilityNote: 'Deterministic security checks remain active.',
      error: 'GEMINI_API_KEY missing',
    };
  }

  const evidencePayload = {
    url: params.url,
    computedScore: params.score,
    classification: params.classification,
    failedOrWarnChecks: params.checks
      .filter((c) => c.status === 'fail' || c.status === 'warn' || c.status === 'unavailable')
      .map((c) => ({ module: c.module, label: c.label, status: c.status, detail: c.detail })),
    tlsSummary: {
      valid: params.tls.valid,
      issuer: params.tls.issuerOrg || params.tls.issuerCN,
      protocol: params.tls.protocol,
      daysRemaining: params.tls.daysRemaining,
      warnings: params.tls.warnings,
    },
    dependencySummary: {
      totalExternalResources: params.deps.totalExternalResources,
      trackerCount: params.deps.trackers.length,
      vulnerableDeps: params.deps.dependencies.filter((d) => d.cveIds.length > 0).map((d) => `${d.name}@${d.version}`),
      phishingSignals: params.deps.phishingSignals,
    },
  };

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-4-hydrogen',
      system_instruction:
        'You are the WEBGUARD explainable cybersecurity analyst. Analyze the deterministic scan evidence provided and explain the security posture in clear, non-alarmist plain English. Never claim 100% safety or government certification. Ground every statement strictly in the supplied evidence.',
      input: `Analyze this website security scan evidence and return structured JSON:\n${JSON.stringify(evidencePayload)}`,
      generation_config: { thinking_level: 'low' },
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            summary: { type: 'string', description: '2-3 sentence plain-language explanation of the scan findings.' },
            keyRisks: {
              type: 'array',
              items: { type: 'string' },
              description: 'Up to 4 specific, evidence-backed risk observations.',
            },
            recommendations: {
              type: 'array',
              items: { type: 'string' },
              description: 'Up to 4 concrete, actionable steps for the user or site owner.',
            },
            explainabilityNote: {
              type: 'string',
              description: 'Short note explaining which technical checks drove the assessment.',
            },
          },
          required: ['summary', 'keyRisks', 'recommendations', 'explainabilityNote'],
        },
      },
    });

    const raw = interaction.output_text?.trim();
    if (!raw) {
      return {
        available: false,
        summary: 'AI threat analysis returned an empty response.',
        keyRisks: [],
        recommendations: [],
        explainabilityNote: 'Deterministic checks remain authoritative.',
        error: 'Empty AI response',
      };
    }

    const parsed = JSON.parse(raw) as {
      summary: string;
      keyRisks: string[];
      recommendations: string[];
      explainabilityNote: string;
    };

    return {
      available: true,
      summary: parsed.summary,
      keyRisks: parsed.keyRisks ?? [],
      recommendations: parsed.recommendations ?? [],
      explainabilityNote: parsed.explainabilityNote,
    };
  } catch (err) {
    return {
      available: false,
      summary: 'AI threat intelligence service encountered an error during analysis.',
      keyRisks: [],
      recommendations: ['Rely on the deterministic URL, TLS, and dependency checks shown above.'],
      explainabilityNote: 'Upstream AI request failed.',
      error: err instanceof Error ? err.message : 'AI request error',
    };
  }
}

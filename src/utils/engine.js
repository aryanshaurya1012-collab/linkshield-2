// Re-export unified canonical heuristics from shared module
export {
  RISKY_TLDS,
  BRAND_TARGETS,
  TRUSTED_DOMAINS,
  URL_SHORTENERS,
  SENSITIVE_KEYWORDS,
  calculateEntropy,
  extractHostname,
  getRootDomain,
  detectHomograph,
  detectTyposquatting,
  calculateRiskScore
} from '../../shared/heuristics.js';

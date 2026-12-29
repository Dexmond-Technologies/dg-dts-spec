#!/usr/bin/env node
/**
 * DG-DTS v1.0-draft Standalone Conformance Checker (Zero Dependencies, Zero Telemetry).
 *
 * SECURITY WARNING:
 *   The --engine flag loads a local JavaScript module via require().
 *   Run this strictly as a local operator CLI against trusted code. NEVER wrap
 *   this tool behind a public web API or execute it against untrusted PR input.
 *
 * Usage:
 *   node conformance/check_conformance.mjs
 *   node conformance/check_conformance.mjs --vectors ./vectors.json --schema ./dg-dts-assessment.schema.json --engine ./scoreEngine.js
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

function defaultIfExists(candidates) {
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0];
}

function parseArgs(argv) {
  const args = {
    vectors: path.join(__dirname, 'vectors.json'),
    schema: defaultIfExists([
      path.join(__dirname, 'dg-dts-assessment.schema.json'),
      path.join(__dirname, '..', 'docs', 'dg-dts', 'dg-dts-assessment.schema.json'),
    ]),
    engine: path.join(__dirname, '..', 'src', 'assurance', 'scoreEngine.js'),
  };
  for (let i = 2; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === '--vectors' || flag === '--schema' || flag === '--engine') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw new Error(`Missing value for flag ${flag}`);
      }
      args[flag.slice(2)] = path.resolve(next);
      i += 1;
    } else if (flag === '--help' || flag === '-h') {
      console.log('Usage: node check_conformance.mjs [--vectors FILE] [--schema FILE] [--engine FILE]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${flag}`);
    }
  }
  return args;
}

function resolveRef(rootSchema, ref) {
  if (!ref.startsWith('#/')) throw new Error(`Unsupported $ref: ${ref}`);
  return ref
    .slice(2)
    .split('/')
    .reduce((acc, part) => (acc && Object.hasOwn(acc, part) ? acc[part] : undefined), rootSchema);
}

function validateJsonSchema(rootSchema, schema, value, at = '$') {
  const errs = [];
  if (schema.$ref) {
    const target = resolveRef(rootSchema, schema.$ref);
    if (!target) return [`${at}: unresolved $ref ${schema.$ref}`];
    return validateJsonSchema(rootSchema, target, value, at);
  }
  if ('const' in schema && value !== schema.const) {
    errs.push(`${at}: got ${JSON.stringify(value)}, expected const ${JSON.stringify(schema.const)}`);
    return errs;
  }
  if (schema.enum && !schema.enum.includes(value)) {
    errs.push(`${at}: value ${JSON.stringify(value)} not in enum`);
    return errs;
  }
  if (schema.type) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = value === null ? 'null' : Array.isArray(value) ? 'array' : Number.isInteger(value) ? 'integer' : typeof value;
    const typeOk = allowed.includes(actual) || (allowed.includes('number') && actual === 'integer');
    if (!typeOk) {
      errs.push(`${at}: type=${actual}, expected=${allowed.join('|')}`);
      return errs;
    }
  }
  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      errs.push(`${at}: string length ${value.length} < ${schema.minLength}`);
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      errs.push(`${at}: string ${JSON.stringify(value)} does not match ${schema.pattern}`);
    }
    if (schema.format === 'date-time' && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(value)) {
      errs.push(`${at}: invalid ISO date-time ${JSON.stringify(value)}`);
    }
  }
  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) errs.push(`${at}: ${value} < min ${schema.minimum}`);
    if (typeof schema.maximum === 'number' && value > schema.maximum) errs.push(`${at}: ${value} > max ${schema.maximum}`);
  }
  if (Array.isArray(value) && schema.items) {
    value.forEach((item, idx) => errs.push(...validateJsonSchema(rootSchema, schema.items, item, `${at}[${idx}]`)));
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const req = schema.required || [];
    for (const k of req) {
      if (!Object.hasOwn(value, k)) errs.push(`${at}: missing required property '${k}'`);
    }
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(value)) {
      if (Object.hasOwn(props, k)) {
        errs.push(...validateJsonSchema(rootSchema, props[k], v, `${at}.${k}`));
      } else if (schema.additionalProperties === false) {
        errs.push(`${at}: unexpected additional property '${k}'`);
      }
    }
  }
  return errs;
}

function checkExpectations(result, expect, rootSchema) {
  const failures = validateJsonSchema(rootSchema, rootSchema, result);
  if (result.classification !== expect.classification) {
    failures.push(`classification=${result.classification} expected=${expect.classification}`);
  }
  if (result.assuranceLevel?.code !== expect.assuranceLevelCode) {
    failures.push(`assuranceLevel.code=${result.assuranceLevel?.code} expected=${expect.assuranceLevelCode}`);
  }
  if (result.assuranceLevel?.level !== expect.assuranceLevel) {
    failures.push(`assuranceLevel.level=${result.assuranceLevel?.level} expected=${expect.assuranceLevel}`);
  }
  if (result.isRegulatoryCertification !== expect.isRegulatoryCertification) {
    failures.push(`isRegulatoryCertification=${result.isRegulatoryCertification} expected=${expect.isRegulatoryCertification}`);
  }
  if (result.assuranceLevel?.isRegulatoryCertification !== false) {
    failures.push('assuranceLevel.isRegulatoryCertification MUST be false');
  }
  if ('overallExact' in expect && result.scores?.overallAssurance !== expect.overallExact) {
    failures.push(`overallAssurance=${result.scores?.overallAssurance} expected=${expect.overallExact}`);
  }
  if ('overallMax' in expect && !(typeof result.scores?.overallAssurance === 'number' && result.scores.overallAssurance <= expect.overallMax)) {
    failures.push(`overallAssurance=${result.scores?.overallAssurance} expected <= ${expect.overallMax}`);
  }
  if ('overallMin' in expect && !(typeof result.scores?.overallAssurance === 'number' && result.scores.overallAssurance >= expect.overallMin)) {
    failures.push(`overallAssurance=${result.scores?.overallAssurance} expected >= ${expect.overallMin}`);
  }
  if ('deploymentCoverageExact' in expect && result.dimensions?.technical?.deploymentCoverage !== expect.deploymentCoverageExact) {
    failures.push(`deploymentCoverage=${result.dimensions?.technical?.deploymentCoverage} expected=${expect.deploymentCoverageExact}`);
  }
  if ('deploymentExact' in expect && result.scores?.deployment !== expect.deploymentExact) {
    failures.push(`deployment=${result.scores?.deployment} expected=${expect.deploymentExact}`);
  }
  if ('chainOfTrustExact' in expect && result.dimensions?.technical?.chainOfTrust !== expect.chainOfTrustExact) {
    failures.push(`chainOfTrust=${result.dimensions?.technical?.chainOfTrust} expected=${expect.chainOfTrustExact}`);
  }
  if ('algorithmHygieneExact' in expect && result.dimensions?.technical?.algorithmHygiene !== expect.algorithmHygieneExact) {
    failures.push(`algorithmHygiene=${result.dimensions?.technical?.algorithmHygiene} expected=${expect.algorithmHygieneExact}`);
  }
  if ('algorithmHygieneMax' in expect && !(typeof result.dimensions?.technical?.algorithmHygiene === 'number' && result.dimensions.technical.algorithmHygiene <= expect.algorithmHygieneMax)) {
    failures.push(`algorithmHygiene=${result.dimensions?.technical?.algorithmHygiene} expected <= ${expect.algorithmHygieneMax}`);
  }
  if ('signatureLifecycleExact' in expect && result.dimensions?.technical?.signatureLifecycle !== expect.signatureLifecycleExact) {
    failures.push(`signatureLifecycle=${result.dimensions?.technical?.signatureLifecycle} expected=${expect.signatureLifecycleExact}`);
  }
  if ('domainCoverageExact' in expect && result.scores?.domainCoverage !== expect.domainCoverageExact) {
    failures.push(`domainCoverage=${result.scores?.domainCoverage} expected=${expect.domainCoverageExact}`);
  }
  if ('recursiveValidationState' in expect && result.recursiveValidation?.state !== expect.recursiveValidationState) {
    failures.push(`recursiveValidation.state=${result.recursiveValidation?.state} expected=${expect.recursiveValidationState}`);
  }
  if (expect.governanceAllNull) {
    const gov = result.dimensions?.governance || {};
    for (const [k, v] of Object.entries(gov)) {
      if (v !== null) failures.push(`governance.${k}=${v} expected=null`);
    }
  }
  return failures;
}

const args = parseArgs(process.argv);
const rawVectors = fs.readFileSync(args.vectors);
const vectorsSha256 = crypto.createHash('sha256').update(rawVectors).digest('hex');
const suite = JSON.parse(rawVectors.toString('utf8'));
const schema = JSON.parse(fs.readFileSync(args.schema, 'utf8'));
const nowMs = Date.parse(suite.now_iso);
if (!Number.isFinite(nowMs) || !Array.isArray(suite.vectors) || suite.vectors.length === 0) {
  throw new Error('Invalid conformance vectors file');
}
const { evaluateDnsTrustScore, SCORING_ENGINE_VERSION } = require(args.engine);
if (typeof evaluateDnsTrustScore !== 'function') {
  throw new Error(`Engine at ${args.engine} does not export evaluateDnsTrustScore()`);
}

let failed = 0;
for (const vec of suite.vectors) {
  const result = evaluateDnsTrustScore({ ...vec.input, nowMs });
  const errs = checkExpectations(result, vec.expect, schema);
  if (errs.length > 0) {
    failed += 1;
    console.error(`FAIL ${vec.id}: ${errs.join('; ')}`);
  } else {
    console.log(`PASS ${vec.id} (${result.classification}, L${result.assuranceLevel.level}, overall=${result.scores.overallAssurance})`);
  }
}

console.log(`SUMMARY suite=${suite.suite_id} engine=${SCORING_ENGINE_VERSION} passed=${suite.vectors.length - failed}/${suite.vectors.length} vectors_sha256=${vectorsSha256}`);
if (failed > 0) process.exit(1);

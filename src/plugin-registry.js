const IDENTIFIER = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;
const METADATA_IDENTIFIER = /^[a-z][a-z0-9]*(?:[._:-][a-z0-9]+)*$/;
const UPSTREAM_ERROR_IDENTIFIER = /^[A-Za-z][A-Za-z0-9_.:-]*$/;
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const CONFIG_TYPES = new Set(['string', 'number', 'integer', 'boolean']);
const STANDARD_ERRORS = new Set([
  'authentication_required',
  'dependency_unavailable',
  'forbidden',
  'invalid_request',
  'not_found',
  'rate_limited',
  'upstream_error'
]);
const ROOT_FIELDS = new Set([
  'schemaVersion',
  'id',
  'provider',
  'version',
  'category',
  'authentication',
  'configurationSchema',
  'permissions',
  'capabilities',
  'operations',
  'credentialValidation',
  'health',
  'errorMapping',
  'disconnectProcedure',
  'auditRequirements'
]);
const MAX_MANIFEST_NODES = 2000;
const MAX_MANIFEST_DEPTH = 20;
const MAX_MANIFEST_STRING_LENGTH = 4096;
const MAX_MANIFEST_COLLECTION_LENGTH = 256;

function isRecord(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertRecord(value, path) {
  if (!isRecord(value)) throw new TypeError(`${path} must be an object`);
}

function snapshotManifestValue(value, path = 'manifest', state = { nodes: 0 }, depth = 0) {
  state.nodes += 1;
  if (state.nodes > MAX_MANIFEST_NODES || depth > MAX_MANIFEST_DEPTH) {
    throw new TypeError('manifest exceeds structural limits');
  }
  if (typeof value === 'string') {
    if (value.length > MAX_MANIFEST_STRING_LENGTH) {
      throw new TypeError(`${path} exceeds the maximum length`);
    }
    return value;
  }
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (Array.isArray(value)) {
    if (value.length > MAX_MANIFEST_COLLECTION_LENGTH) {
      throw new TypeError(`${path} exceeds the maximum item count`);
    }
    const descriptors = Object.getOwnPropertyDescriptors(value);
    const keys = Reflect.ownKeys(descriptors);
    if (keys.some((key) => key !== 'length' &&
        (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key)))) {
      throw new TypeError(`${path} contains unsupported array properties`);
    }
    const result = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = descriptors[index];
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
        throw new TypeError(`${path} must contain only enumerable data items`);
      }
      result.push(snapshotManifestValue(
        descriptor.value,
        `${path}[${index}]`,
        state,
        depth + 1
      ));
    }
    return Object.freeze(result);
  }
  if (value === null || typeof value !== 'object') {
    throw new TypeError(`${path} contains a non-JSON value`);
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(`${path} must contain plain objects`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const result = Object.create(null);
  const keys = Reflect.ownKeys(descriptors);
  if (keys.length > MAX_MANIFEST_COLLECTION_LENGTH) {
    throw new TypeError(`${path} exceeds the maximum property count`);
  }
  for (const key of keys) {
    if (typeof key !== 'string') throw new TypeError(`${path} contains a symbol property`);
    const descriptor = descriptors[key];
    if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new TypeError(`${path}.${key} must be an enumerable data property`);
    }
    Object.defineProperty(result, key, {
      value: snapshotManifestValue(descriptor.value, `${path}.${key}`, state, depth + 1),
      enumerable: true
    });
  }
  return Object.freeze(result);
}

function assertExactFields(value, fields, path) {
  const allowed = new Set(fields);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new TypeError(`${path}.${key} is not supported`);
  }
  for (const field of fields) {
    if (!Object.hasOwn(value, field)) throw new TypeError(`${path}.${field} is required`);
  }
}

function assertText(value, path, pattern = null) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value ||
      (pattern && !pattern.test(value))) {
    throw new TypeError(`${path} is invalid`);
  }
}

function assertSemver(value, path) {
  const match = SEMVER.exec(value);
  if (!match) throw new TypeError(`${path} is invalid`);
  const prerelease = match[4];
  if (prerelease && prerelease.split('.').some((identifier) =>
    /^\d+$/.test(identifier) && identifier.length > 1 && identifier.startsWith('0')
  )) {
    throw new TypeError(`${path} is invalid`);
  }
}

function assertBoolean(value, path) {
  if (typeof value !== 'boolean') throw new TypeError(`${path} must be a boolean`);
}

function assertUniqueStringList(value, path, { pattern = IDENTIFIER, nonempty = true } = {}) {
  if (!Array.isArray(value) || (nonempty && value.length === 0)) {
    throw new TypeError(`${path} must be ${nonempty ? 'a nonempty' : 'an'} array`);
  }
  const seen = new Set();
  for (const [index, item] of value.entries()) {
    assertText(item, `${path}[${index}]`, pattern);
    if (seen.has(item)) throw new TypeError(`${path} contains duplicate values`);
    seen.add(item);
  }
  return seen;
}

function validateConfigurationSchema(schema, authentication) {
  const path = 'manifest.configurationSchema';
  assertRecord(schema, path);
  assertExactFields(schema, ['type', 'properties', 'required', 'additionalProperties'], path);
  if (schema.type !== 'object' || schema.additionalProperties !== false) {
    throw new TypeError(`${path} must be a closed object schema`);
  }
  assertRecord(schema.properties, `${path}.properties`);
  const propertyNames = Object.keys(schema.properties);
  const propertySet = new Set(propertyNames);
  for (const [name, field] of Object.entries(schema.properties)) {
    assertText(name, `${path}.properties key`, IDENTIFIER);
    assertRecord(field, `${path}.properties.${name}`);
    assertExactFields(field, ['type', 'description', 'secret'], `${path}.properties.${name}`);
    if (!CONFIG_TYPES.has(field.type)) {
      throw new TypeError(`${path}.properties.${name}.type is unsupported`);
    }
    assertText(field.description, `${path}.properties.${name}.description`);
    assertBoolean(field.secret, `${path}.properties.${name}.secret`);
  }

  const requiredProperties = assertUniqueStringList(
    schema.required,
    `${path}.required`,
    { nonempty: false }
  );
  for (const name of requiredProperties) {
    if (!propertySet.has(name)) throw new TypeError(`${path}.required references an unknown property`);
  }

  const authProperties = assertUniqueStringList(
    authentication.requiredProperties,
    'manifest.authentication.requiredProperties',
    { nonempty: false }
  );
  for (const name of authProperties) {
    if (!propertySet.has(name)) {
      throw new TypeError('manifest.authentication.requiredProperties references an unknown property');
    }
  }
}

function validateBehavior(value, path) {
  assertRecord(value, path);
  assertExactFields(value, ['supported', 'description'], path);
  assertBoolean(value.supported, `${path}.supported`);
  assertText(value.description, `${path}.description`);
}

export function validatePluginManifest(manifest) {
  manifest = snapshotManifestValue(manifest);
  assertRecord(manifest, 'manifest');
  for (const key of Object.keys(manifest)) {
    if (!ROOT_FIELDS.has(key)) throw new TypeError(`manifest.${key} is not supported`);
  }
  for (const field of ROOT_FIELDS) {
    if (!Object.hasOwn(manifest, field)) throw new TypeError(`manifest.${field} is required`);
  }
  if (manifest.schemaVersion !== 1) {
    throw new TypeError('manifest.schemaVersion is unsupported');
  }
  assertText(manifest.id, 'manifest.id', IDENTIFIER);
  assertText(manifest.provider, 'manifest.provider', IDENTIFIER);
  assertText(manifest.version, 'manifest.version');
  assertSemver(manifest.version, 'manifest.version');
  assertText(manifest.category, 'manifest.category', IDENTIFIER);

  assertRecord(manifest.authentication, 'manifest.authentication');
  assertExactFields(
    manifest.authentication,
    ['strategy', 'requiredProperties'],
    'manifest.authentication'
  );
  assertText(manifest.authentication.strategy, 'manifest.authentication.strategy', IDENTIFIER);
  validateConfigurationSchema(manifest.configurationSchema, manifest.authentication);

  assertUniqueStringList(manifest.permissions, 'manifest.permissions', {
    pattern: METADATA_IDENTIFIER
  });
  assertUniqueStringList(manifest.capabilities, 'manifest.capabilities', {
    pattern: METADATA_IDENTIFIER
  });
  assertUniqueStringList(manifest.operations, 'manifest.operations', {
    pattern: METADATA_IDENTIFIER
  });
  validateBehavior(manifest.credentialValidation, 'manifest.credentialValidation');
  validateBehavior(manifest.health, 'manifest.health');
  validateBehavior(manifest.disconnectProcedure, 'manifest.disconnectProcedure');

  assertRecord(manifest.errorMapping, 'manifest.errorMapping');
  const errorMappings = Object.entries(manifest.errorMapping);
  if (errorMappings.length === 0) throw new TypeError('manifest.errorMapping must not be empty');
  for (const [upstreamError, normalizedError] of errorMappings) {
    assertText(upstreamError, 'manifest.errorMapping key', UPSTREAM_ERROR_IDENTIFIER);
    if (!STANDARD_ERRORS.has(normalizedError)) {
      throw new TypeError(`manifest.errorMapping.${upstreamError} is not a standard error`);
    }
  }

  assertRecord(manifest.auditRequirements, 'manifest.auditRequirements');
  assertExactFields(
    manifest.auditRequirements,
    ['events', 'redactsCredentials'],
    'manifest.auditRequirements'
  );
  assertUniqueStringList(manifest.auditRequirements.events, 'manifest.auditRequirements.events');
  assertBoolean(
    manifest.auditRequirements.redactsCredentials,
    'manifest.auditRequirements.redactsCredentials'
  );
  if (!manifest.auditRequirements.redactsCredentials) {
    throw new TypeError('manifest.auditRequirements.redactsCredentials must be true');
  }

  return manifest;
}

export function createPluginRegistry(manifests = []) {
  if (!Array.isArray(manifests)) throw new TypeError('manifests must be an array');
  const entries = new Map();
  for (const manifest of manifests) {
    const validated = validatePluginManifest(manifest);
    if (entries.has(validated.id)) {
      throw new TypeError(`duplicate plugin manifest id: ${validated.id}`);
    }
    entries.set(validated.id, validated);
  }

  return Object.freeze({
    list() {
      return [...entries.values()];
    },
    get(id) {
      return entries.get(id) ?? null;
    }
  });
}

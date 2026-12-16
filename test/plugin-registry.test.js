import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createPluginRegistry, validatePluginManifest } from '../src/plugin-registry.js';

function manifest(overrides = {}) {
  return {
    schemaVersion: 1,
    id: 'demo.connector',
    provider: 'demo',
    version: '1.2.3',
    category: 'developer-tools',
    authentication: {
      strategy: 'api-key',
      requiredProperties: ['api-key']
    },
    configurationSchema: {
      type: 'object',
      properties: {
        'api-key': {
          type: 'string',
          description: 'Credential supplied by the tenant',
          secret: true
        },
        region: {
          type: 'string',
          description: 'Optional deployment region',
          secret: false
        }
      },
      required: ['api-key'],
      additionalProperties: false
    },
    permissions: ['resource:read'],
    capabilities: ['text-generation'],
    operations: ['generate'],
    credentialValidation: {
      supported: false,
      description: 'No external validation implementation is registered'
    },
    health: {
      supported: false,
      description: 'No external health check is implemented'
    },
    errorMapping: {
      INVALID_CREDENTIAL: 'authentication_required',
      TEMPORARY_FAILURE: 'upstream_error'
    },
    disconnectProcedure: {
      supported: false,
      description: 'No external disconnect operation is implemented'
    },
    auditRequirements: {
      events: ['credential.create', 'credential.revoke'],
      redactsCredentials: true
    },
    ...overrides
  };
}

describe('plugin manifest registry', () => {
  it('accepts a complete versioned metadata manifest without activating it', () => {
    const validated = validatePluginManifest(manifest());
    assert.equal(validated.id, 'demo.connector');
    assert.equal(validated.schemaVersion, 1);
    assert.equal(validated.credentialValidation.supported, false);
  });

  it('rejects missing and unknown fields and unsupported schema versions', () => {
    const missing = manifest();
    delete missing.health;
    assert.throws(() => validatePluginManifest(missing), /manifest.health is required/);

    assert.throws(
      () => validatePluginManifest({ ...manifest(), executable: 'run.js' }),
      /manifest.executable is not supported/
    );
    assert.throws(
      () => validatePluginManifest({ ...manifest(), schemaVersion: 2 }),
      /schemaVersion is unsupported/
    );
  });

  it('validates version strings, permissions, and behavior declarations', () => {
    assert.throws(
      () => validatePluginManifest({ ...manifest(), version: 'latest' }),
      /manifest.version is invalid/
    );
    for (const version of ['1.2.3-', '1.2.3+', '1.2.3-01']) {
      assert.throws(
        () => validatePluginManifest({ ...manifest(), version }),
        /manifest.version is invalid/
      );
    }
    assert.doesNotThrow(
      () => validatePluginManifest({ ...manifest(), version: '1.2.3-rc.1+build.007' })
    );
    assert.throws(
      () => validatePluginManifest({ ...manifest(), permissions: ['resource:read', 'resource:read'] }),
      /manifest.permissions contains duplicate values/
    );
    assert.throws(
      () => validatePluginManifest({
        ...manifest(),
        credentialValidation: { supported: true, description: '' }
      }),
      /credentialValidation.description is invalid/
    );
    assert.throws(
      () => validatePluginManifest({
        ...manifest(),
        auditRequirements: { events: ['credential.create'], redactsCredentials: false }
      }),
      /redactsCredentials must be true/
    );
  });

  it('constrains configuration fields and normalized error mappings', () => {
    const unsupportedField = manifest();
    unsupportedField.configurationSchema.properties.region.format = 'uri';
    assert.throws(() => validatePluginManifest(unsupportedField), /properties.region.format is not supported/);

    const unknownRequired = manifest();
    unknownRequired.configurationSchema.required = ['missing'];
    assert.throws(() => validatePluginManifest(unknownRequired), /references an unknown property/);

    const unsafeError = manifest({ errorMapping: { INVALID_CREDENTIAL: 'raw_upstream_error' } });
    assert.throws(() => validatePluginManifest(unsafeError), /is not a standard error/);
  });

  it('rejects duplicate IDs and returns immutable registry metadata', () => {
    assert.throws(
      () => createPluginRegistry([manifest(), manifest()]),
      /duplicate plugin manifest id: demo.connector/
    );

    const input = manifest();
    const registry = createPluginRegistry([input]);
    input.permissions[0] = 'resource:admin';

    const listed = registry.list();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].permissions[0], 'resource:read');
    assert.equal(registry.get('demo.connector').id, 'demo.connector');
    assert.equal(registry.get('missing'), null);
    assert.throws(() => { listed[0].id = 'changed'; }, TypeError);
  });

  it('rejects getters without invoking them', () => {
    let getterCalls = 0;
    const unsafe = manifest();
    Object.defineProperty(unsafe, 'id', {
      enumerable: true,
      get() {
        getterCalls += 1;
        return 'demo.connector';
      }
    });

    assert.throws(() => validatePluginManifest(unsafe), /manifest.id must be an enumerable data property/);
    assert.equal(getterCalls, 0);
  });

  it('starts with an empty registry when no manifests are configured', () => {
    const registry = createPluginRegistry();
    assert.deepEqual(registry.list(), []);
    assert.equal(registry.get('any.plugin'), null);
  });
});

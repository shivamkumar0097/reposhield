const F = (definition) => ({ category: 'file', line: 1, column: 1, ...definition })

const isEnvFile = (name) => /^\.env(?:\.[^.]+)?$/.test(name)
  && !/\.(?:example|sample|template|dist|defaults)$/i.test(name)

export const fileRules = [
  F({
    id: 'sensitive-env-file',
    title: 'Real environment file committed',
    severity: 'high',
    description: 'A .env file usually contains API keys and database URLs. Commit .env.example instead.',
    test: ({ name }) => isEnvFile(name),
    message: 'Environment file may contain live credentials',
  }),
  F({
    id: 'sensitive-private-key-file',
    title: 'Private key material committed',
    severity: 'critical',
    description: 'Key store and certificate files can contain private keys that must never be committed.',
    test: ({ name }) => /\.(?:pem|key|p12|pfx|jks|keystore|ppk)$/i.test(name) && !/\.pub$/i.test(name),
    message: 'Key or certificate file found',
  }),
  F({
    id: 'sensitive-ssh-key-file',
    title: 'SSH private key committed',
    severity: 'critical',
    description: 'SSH private keys allow direct access to servers and code hosts.',
    test: ({ name }) => /^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$/.test(name),
    message: 'SSH private key file found',
  }),
  F({
    id: 'sensitive-npmrc',
    title: '.npmrc with registry token',
    severity: 'high',
    description: 'An .npmrc with an auth token can publish packages or read private registry packages.',
    test: ({ name, content }) => name === '.npmrc' && /_authToken\s*=|_auth\s*=|:_password\s*=/i.test(content),
    message: '.npmrc contains registry credentials',
  }),
  F({
    id: 'sensitive-netrc',
    title: 'Credential store (.netrc) committed',
    severity: 'high',
    description: '.netrc files store plaintext logins for curl, git and other tools.',
    test: ({ name }) => name === '.netrc' || name === '_netrc',
    message: 'Credential file found',
  }),
  F({
    id: 'sensitive-git-credentials',
    title: 'Git credential store committed',
    severity: 'critical',
    description: '.git-credentials stores plaintext usernames and tokens for git hosts.',
    test: ({ name }) => name === '.git-credentials',
    message: 'Plaintext git credentials found',
  }),
  F({
    id: 'sensitive-service-account',
    title: 'Service account credentials JSON',
    severity: 'high',
    description: 'Service account JSON files often contain private keys for cloud projects.',
    test: ({ name, content }) => /^(?:service[-_]?account|serviceaccount|credentials|firebase-adminsdk)[^/]*\.json$/i.test(name)
      && /"private_key"\s*:/.test(content),
    message: 'Service account private key JSON found',
  }),
  F({
    id: 'sensitive-pypirc',
    title: 'PyPI credentials file committed',
    severity: 'high',
    description: '.pypirc stores PyPI upload tokens and passwords in plaintext.',
    test: ({ name }) => name === '.pypirc',
    message: 'PyPI credentials file found',
  }),
  F({
    id: 'sensitive-terraform-state',
    title: 'Terraform state file committed',
    severity: 'high',
    description: 'Terraform state frequently contains plaintext secrets and infrastructure details.',
    test: ({ name }) => /\.tfstate(?:\.backup)?$/i.test(name),
    message: 'Terraform state file found',
  }),
  F({
    id: 'sensitive-google-services',
    title: 'Cloud credentials JSON committed',
    severity: 'high',
    description: 'Cloud credential files may contain private keys or refresh tokens.',
    test: ({ name, content }) => /(?:^|[._-])credentials?[^/]*\.json$|^application_default_credentials\.json$/i.test(name)
      && /"(?:private_key|refresh_token|client_secret)"\s*:/.test(content),
    message: 'Credential JSON found',
  }),
]

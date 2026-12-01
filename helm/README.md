# dkim-milter

The Helm chart of the DKIM signing milter of [YariloMail](https://yarilomail.org).
It signs each message with the DKIM key of its `From:` domain; keys are read
per domain from a PostgreSQL or MySQL table, their private halves encrypted with
Vault Transit.

## Install

The chart needs the `dkim` table and a Vault Transit key; the
[documentation](https://doc.yarilomail.org/latest/relay/dkim_milter.html) covers
both, every chart value, and the mail server side. Then:

```sh
helm install dkim-milter oci://ghcr.io/yarilomail/charts/dkim-milter \
  --version <version> -n mail -f my-values.yaml
```

## Verify the chart

Each released chart is signed with a keyless cosign signature issued to the
release workflow of this repository:

```sh
cosign verify ghcr.io/yarilomail/charts/dkim-milter:<version> \
  --certificate-identity https://github.com/yarilomail/dkim-milter/.github/workflows/ci.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License

AGPL-3.0.

# Agent guidance

- When verifying, establish a single owner location for each trust decision. Never independently re-derive signing keys, certificates, canonicalized values, or other aspects of the signature that are already handled. If the API does not allow for passing this information to where it's needed, stop and change the API.
- Do not impose constraints on HTTP messages unless those constraints concern the integrity or authenticity of the signature. Application-level validation of message content belongs to the caller.
- Do not edit `Changes.rst`; it is generated automatically by the release machinery.
- Do not customize Sphinx autodoc configuration or directives to list individual symbols or member lists. All autodoc configuration must be generic.
- Public APIs must be documented. Private modules, classes, and helper functions must use an underscore prefix.
- Do not use `__all__` to control which symbols get exported.

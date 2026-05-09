Place signed updates.json, updates.json.sig and the actual update package
(e.g. app-1.0.1.zip) in this directory. The server statically serves them
under /releases/, plus exposes /updates/latest as a JSON endpoint.

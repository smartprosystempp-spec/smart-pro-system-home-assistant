FROM alpine:latest

ARG BUILD_VERSION="0.0.0"
ENV ADDON_VERSION="${BUILD_VERSION}"

RUN apk add --no-cache bash curl ca-certificates python3 py3-boto3 py3-pynacl

COPY run.sh /
COPY index.html /
COPY style.css /
COPY script.js /
COPY customer_ui.css /
COPY customer_ui.js /
COPY recovery_verifier.py /
COPY recovery_stage.py /
COPY ha_credential_handoff_qa_agent.py /
COPY sp_customer_admin_access.py /
COPY sp_customer_admin_access.js /
COPY ha_readback.py /
COPY core_session_qa.py /
COPY app.py /
COPY sps_http_security.py /

# Additive UI inclusion at build time: the original index.html and business
# logic remain byte-identical in the repository; fail the build if not included.
# 3.0.63: every asset link carries the build version, so browsers load the new files after an update
# (with a fixed ?v= the old cached script.js / customer_ui.js kept running).
RUN V="$(echo "${BUILD_VERSION}" | tr -cd '0-9.')" && [ -n "$V" ] || V="0" ; \
  sed -i \
  -e "s@</head>@<link rel=\"stylesheet\" href=\"customer_ui.css?v=${V}\"></head>@" \
  -e "s@</body>@<script defer src=\"customer_ui.js?v=${V}\"></script></body>@" \
  -e "s@?v=3058@?v=${V}@g" \
  /index.html \
  && grep -q "customer_ui.css?v=${V}" /index.html \
  && grep -q "customer_ui.js?v=${V}" /index.html \
  && ! grep -q '?v=3058' /index.html \
  && chmod a+x /run.sh

CMD [ "/run.sh" ]

FROM python:3.12-slim
RUN openssl req -x509 -newkey rsa:1024 -nodes -keyout key.pem -out cert.pem -days 365  # QSCS-EXPECT[PQC009]
RUN ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 -N ""  # QSCS-EXPECT[PQC003]
ENV GODEBUG=tlsmlkem=0  # QSCS-EXPECT[PQC016]

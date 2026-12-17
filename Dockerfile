FROM python:3.12-alpine3.22
RUN apk add --no-cache nftables
WORKDIR /app
COPY soc /app/soc
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY deploy/protected /srv
COPY deploy/decoy.nft /etc/decoy.nft

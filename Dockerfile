FROM apify/actor-node-playwright-chrome:latest

USER root

RUN apt-get update && \
    apt-get install -y python3 python3-venv python3-full && \
    apt-get clean && rm -rf /var/lib/apt/lists/* && \
    python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir apify-client pandas

COPY package.json package-lock.json* ./
RUN npm install --omit=dev --unsafe-perm && \
    mkdir -p /home/node && \
    chown -R node:node /home/node /opt/venv

USER node
COPY . ./

CMD ["npm", "start"]

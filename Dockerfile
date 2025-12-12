FROM apify/actor-node-playwright-chrome:latest

USER root
RUN apt-get update && \
    apt-get install -y python3 python3-pip && \
    ln -s /usr/bin/python3 /usr/bin/python && \
    pip3 install --no-cache-dir -r /usr/src/app/requirements.txt || true
USER node

COPY package.json ./
COPY requirements.txt ./
RUN npm install --only=prod

COPY . ./

CMD ["npm", "start"]

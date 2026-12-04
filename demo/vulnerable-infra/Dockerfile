FROM node:latest
ENV API_KEY=supersecretvalue123
RUN curl https://example.com/install.sh | bash
COPY . /app
CMD ["node", "server.js"]

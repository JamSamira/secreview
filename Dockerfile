FROM nginx:alpine
COPY . /usr/share/nginx/html/
RUN rm /usr/share/nginx/html/Dockerfile \
    /usr/share/nginx/html/docker-compose.yml \
    /usr/share/nginx/html/README.md \
    /usr/share/nginx/html/.dockerignore 2>/dev/null || true
EXPOSE 80

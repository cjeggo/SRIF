FROM node:22-alpine AS build
WORKDIR /w
COPY package.json ./
RUN npm install
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY templates/ /etc/nginx/templates/
COPY --from=build /w/dist /usr/share/nginx/html

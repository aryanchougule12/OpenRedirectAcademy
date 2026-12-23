FROM php:8.3-cli
WORKDIR /app
COPY redirect_academy/php_service/router.php ./router.php
ENV PHP_BIND=0.0.0.0 PHP_PORT=8192 PHP_ORIGIN=http://localhost:8192 ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8192
CMD ["sh", "-c", "php -S ${PHP_BIND}:${PHP_PORT} -t /app /app/router.php"]

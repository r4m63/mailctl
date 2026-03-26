# !/bin/bash
# перезапуск контейнера и выполнение init-скрипта для проверки его работоспособности

docker compose -f test/init-script/docker-compose.rocky10.yml down
docker compose -f test/init-script/docker-compose.rocky10.yml up -d
docker compose -f test/init-script/docker-compose.rocky10.yml cp mailctl-init.sh rocky10-mailctl:/root/mailctl-init.sh
docker compose -f test/init-script/docker-compose.rocky10.yml exec -it rocky10-mailctl bash -lc 'chmod +x /root/mailctl-init.sh && FIREWALL_ENABLE=0 /root/mailctl-init.sh'

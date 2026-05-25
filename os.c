#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/msg.h>
#include <unistd.h>

#define MAX_WALLETS_PER_BLOCK 100
#define WALLET_HASH_SIZE 16
#define MAX_TRANSACTIONS 1000000
#define HASH_MAP_SIZE 1000003

struct Block {
    int wallet_count;
    char wallet_hashes[MAX_WALLETS_PER_BLOCK][WALLET_HASH_SIZE + 1];
};

struct RecvMessageBuffer {
    long mtype;
    int security_value;
    int decryption_key;
};

struct SendMessageBuffer {
    long mtype;
    long long sum;
};

struct Transaction {
    char sender[WALLET_HASH_SIZE + 1];
    char receiver[WALLET_HASH_SIZE + 1];
    char hash[64];
    long long amount;
    int leading_zeros;
    int tx_index;
};

struct TxNode {
    struct Transaction *tx;
    struct TxNode *next;
};

struct TxNode *sender_map[HASH_MAP_SIZE];
struct TxNode *receiver_map[HASH_MAP_SIZE];
struct Transaction *tx_list;
int total_transactions_global = 0;

static inline unsigned int wallet_hash(const char *wallet) {
    unsigned int hash = 2166136261u;
    for (int i = 0; i < WALLET_HASH_SIZE; i++) {
        hash ^= (unsigned char)wallet[i];
        hash *= 16777619u;
    }
    return hash % HASH_MAP_SIZE;
}

static inline void insert_sender_tx(const char *wallet, struct Transaction *tx) {
    unsigned int idx = wallet_hash(wallet);
    struct TxNode *node = malloc(sizeof(struct TxNode));
    node->tx = tx;
    node->next = sender_map[idx];
    sender_map[idx] = node;
}

static inline void insert_receiver_tx(const char *wallet, struct Transaction *tx) {
    unsigned int idx = wallet_hash(wallet);
    struct TxNode *node = malloc(sizeof(struct TxNode));
    node->tx = tx;
    node->next = receiver_map[idx];
    receiver_map[idx] = node;
}

static inline void decrypt_wallet_id(const char *encrypted, char *decrypted, int key) {
    int shift = key % WALLET_HASH_SIZE;
    if (shift == 0) {
        memcpy(decrypted, encrypted, WALLET_HASH_SIZE);
    } else {
        memcpy(decrypted, encrypted + WALLET_HASH_SIZE - shift, shift);
        memcpy(decrypted + shift, encrypted, WALLET_HASH_SIZE - shift);
    }
    decrypted[WALLET_HASH_SIZE] = '\0';
}

static inline int count_leading_zeros(const char *hash) {
    int count = 0;
    while (hash[count] == '0' && count < 64) count++;
    return count;
}

void load_transactions(const char *filename) {
    FILE *fp = fopen(filename, "r");
    if (!fp) return;

    tx_list = malloc(MAX_TRANSACTIONS * sizeof(struct Transaction));
    if (!tx_list) return;

    char line[256];
    total_transactions_global = 0;

    while (fgets(line, sizeof(line), fp) && total_transactions_global < MAX_TRANSACTIONS) {
        char timestamp[32];
        struct Transaction *tx = &tx_list[total_transactions_global];
        
        if (sscanf(line, "%s %s %s %s %lld", 
                   timestamp, tx->hash, tx->sender, tx->receiver, &tx->amount) == 5) {
            
            tx->leading_zeros = count_leading_zeros(tx->hash);
            tx->tx_index = total_transactions_global;
            insert_sender_tx(tx->sender, tx);
            insert_receiver_tx(tx->receiver, tx);
            total_transactions_global++;
        }
    }
    fclose(fp);
}

long long validate_block(struct Block *shm_ptr, int block_index, int security_value, int decryption_key) {
    struct Block *blk = &shm_ptr[block_index];
    char decrypted_wallets[MAX_WALLETS_PER_BLOCK][WALLET_HASH_SIZE + 1];
    
    for (int i = 0; i < blk->wallet_count; i++) {
        decrypt_wallet_id(blk->wallet_hashes[i], decrypted_wallets[i], decryption_key);
    }
    
    long long total_sum = 0;
    
    for (int i = 0; i < blk->wallet_count; i++) {
        const char* current_wallet = decrypted_wallets[i];
        unsigned int idx = wallet_hash(current_wallet);
        
        struct TxNode *node = sender_map[idx];
        while (node) {
            struct Transaction *tx = node->tx;
            if (strcmp(tx->sender, current_wallet) == 0 && tx->leading_zeros >= security_value) {
                total_sum += tx->amount;
            }
            node = node->next;
        }
        
        node = receiver_map[idx];
        while (node) {
            struct Transaction *tx = node->tx;
            if (strcmp(tx->receiver, current_wallet) == 0 && tx->leading_zeros >= security_value) {
                if (strcmp(tx->sender, tx->receiver) != 0) {
                    total_sum += tx->amount;
                }
            }
            node = node->next;
        }
    }
    
    return total_sum;
}

void cleanup_hash_maps() {
    for (int i = 0; i < HASH_MAP_SIZE; i++) {
        struct TxNode *node = sender_map[i];
        while (node) {
            struct TxNode *temp = node;
            node = node->next;
            free(temp);
        }
        
        node = receiver_map[i];
        while (node) {
            struct TxNode *temp = node;
            node = node->next;
            free(temp);
        }
    }
    
    if (tx_list) {
        free(tx_list);
        tx_list = NULL;
    }
}

int main(int argc, char *argv[]) {
    if (argc != 2) return 1;

    int t = atoi(argv[1]);
    char input_file[50], transactions_file[50];
    sprintf(input_file, "input_%d.txt", t);
    sprintf(transactions_file, "transactions_%d.txt", t);

    FILE *cfg = fopen(input_file, "r");
    if (!cfg) return 1;

    int num_blocks, total_transactions;
    key_t shm_key, msg_key;
    if (fscanf(cfg, "%d %d %d %d", &total_transactions, &num_blocks, &shm_key, &msg_key) != 4) {
        fclose(cfg);
        return 1;
    }
    fclose(cfg);

    int shmid = shmget(shm_key, sizeof(struct Block) * num_blocks, 0666);
    if (shmid < 0) return 1;
    
    struct Block *shm_ptr = (struct Block *)shmat(shmid, NULL, 0);
    if (shm_ptr == (void *)-1) return 1;

    int msgid = msgget(msg_key, 0666);
    if (msgid < 0) {
        shmdt(shm_ptr);
        return 1;
    }

    memset(sender_map, 0, sizeof(sender_map));
    memset(receiver_map, 0, sizeof(receiver_map));
    
    load_transactions(transactions_file);

    struct RecvMessageBuffer recv_msg;
    struct SendMessageBuffer send_msg;
    send_msg.mtype = 1;

    for (int i = 0; i < num_blocks; i++) {
        if (msgrcv(msgid, &recv_msg, sizeof(recv_msg) - sizeof(long), 2, 0) < 0) break;
        
        int security_value = recv_msg.security_value;
        int decryption_key = recv_msg.decryption_key;
        
        if (security_value == -1 && decryption_key == -1) break;

        send_msg.sum = validate_block(shm_ptr, i, security_value, decryption_key);

        if (msgsnd(msgid, &send_msg, sizeof(send_msg) - sizeof(long), 0) < 0) break;
    }

    cleanup_hash_maps();
    shmdt(shm_ptr);
    return 0;
}
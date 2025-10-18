#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>

#define MAX_CUSTOMERS 1000
#define MAX_CHEFS 4
#define SHOP_CAPACITY 25
#define SOFA_CAPACITY 4

typedef enum { C_ARRIVED, C_ENTERED, C_SEATED, C_WAITING_STAND, C_REQUESTED, C_PAYING, C_LEFT } cust_state_t;
typedef enum { CHEF_IDLE, CHEF_BAKING, CHEF_ACCEPTING } chef_state_t;

typedef struct Customer {
    long ts;
    long id;
    cust_state_t state;
    int next;
    int sofa_slot;
    int assigned_chef;
    bool in_standing;
    bool printed_pay;
    int pay_ready_tick;
    int req_ready_tick;
    bool was_seated;
    int sit_tick; // Records the tick when a customer sits down
} Customer;

typedef struct Chef {
    int id;
    chef_state_t state;
    int ticks_left;
    int current_customer; // index in customers array, -1 if none
    int busy_until_tick;  // global tick when this chef becomes free
} Chef;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t barrier;
static atomic_int global_tick = 0;
static atomic_bool shutdown_flag = false;

static Customer customers[MAX_CUSTOMERS];
static int N = 0;

static int standing_head=-1, standing_tail=-1;
static int sofa_head=-1, sofa_tail=-1;
static int bake_head=-1, bake_tail=-1;
static int pay_head=-1, pay_tail=-1;
static int pay_pending_head=-1, pay_pending_tail=-1;
static int req_pending_head=-1, req_pending_tail=-1;

static int in_shop = 0;
static int sofa_used = 0;
static int baking_slots = 0;
static int register_busy = 0;

static Chef chefs[MAX_CHEFS];

static void q_push(int *h, int *t, int idx){
    customers[idx].next = -1;
    if(*t==-1){ *h=*t=idx; }
    else { customers[*t].next = idx; *t = idx; }
}
static int q_pop(int *h, int *t){
    if(*h==-1) return -1;
    int i=*h; *h = customers[i].next; if(*h==-1) *t=-1; customers[i].next=-1; return i;
}

static void print_customer(int tick, long id, const char* action){
    printf("%d Customer %ld %s\n", tick, id, action);
}
static void print_chef(int tick, int chefId, const char* action, long custId){
    printf("%d Chef %d %s for Customer %ld\n", tick, chefId, action, custId);
}

static void *customer_thread(void *arg){
    int idx = (int)(intptr_t)arg;
    Customer *c = &customers[idx];
    for(;;){
        pthread_barrier_wait(&barrier);
        if(atomic_load(&shutdown_flag)){
            pthread_barrier_wait(&barrier);
            break;
        }
        pthread_mutex_lock(&lock);
        int tick = atomic_load(&global_tick);
        switch(c->state){
            case C_ARRIVED:
                if (tick >= c->ts) {
                    if (in_shop < SHOP_CAPACITY) {
                        in_shop++;
                        c->state = C_ENTERED;
                        print_customer(tick, c->id, "enters");
                    } else {
                        // print_customer(tick, c->id, "turned away");
                        c->state = C_LEFT;
                    }
                }
                break;
            case C_ENTERED:
            case C_WAITING_STAND:
                if(sofa_used < SOFA_CAPACITY){
                    sofa_used++;
                    c->state = C_SEATED;
                    c->was_seated = true;
                    c->sit_tick = tick; // Record the time the customer sits
                    q_push(&sofa_head, &sofa_tail, idx);
                    print_customer(tick, c->id, "sits");
                } else if(!c->in_standing){
                    c->in_standing = true;
                    c->state = C_WAITING_STAND;
                    q_push(&standing_head, &standing_tail, idx);
                }
                break;
            case C_SEATED:
                // Ensure at least one tick has passed since sitting
                if(tick > c->sit_tick && sofa_head == idx){
                    q_pop(&sofa_head, &sofa_tail);
                    c->req_ready_tick = tick + 1;
                    q_push(&req_pending_head, &req_pending_tail, idx);
                    c->state = C_REQUESTED;
                    print_customer(tick, c->id, "requests cake");
                }
                break;
            default: break;
        }
        pthread_mutex_unlock(&lock);
        pthread_barrier_wait(&barrier);
    }
    return NULL;
}

static void *chef_thread(void *arg){
    int cid = (int)(intptr_t)arg;
    Chef *ch = &chefs[cid-1];
    for(;;){
        pthread_barrier_wait(&barrier);
        if(atomic_load(&shutdown_flag)){
            pthread_barrier_wait(&barrier);
            break;
        }
        pthread_mutex_lock(&lock);
        int tick = atomic_load(&global_tick);
        if(ch->state == CHEF_IDLE){
            while (pay_pending_head != -1) {
                int head = pay_pending_head;
                if (customers[head].pay_ready_tick <= tick) {
                    (void)q_pop(&pay_pending_head, &pay_pending_tail);
                    q_push(&pay_head, &pay_tail, head);
                } else {
                    break;
                }
            }
            while (req_pending_head != -1) {
                int head = req_pending_head;
                if (customers[head].req_ready_tick <= tick) {
                    (void)q_pop(&req_pending_head, &req_pending_tail);
                    q_push(&bake_head, &bake_tail, head);
                } else {
                    break;
                }
            }
            if(pay_head != -1 && register_busy==0 && ch->busy_until_tick <= tick){
                int cidx = q_pop(&pay_head, &pay_tail);
                register_busy = 1;
                ch->state = CHEF_ACCEPTING;
                ch->ticks_left = 2;
                ch->current_customer = cidx;
                customers[cidx].assigned_chef = cid;
                print_chef(tick, cid, "accepts payment", customers[cidx].id);
                ch->busy_until_tick = tick + 2;
            } else if(bake_head != -1 && baking_slots < MAX_CHEFS && ch->busy_until_tick <= tick){
                int cidx = q_pop(&bake_head, &bake_tail);
                ch->state = CHEF_BAKING;
                ch->ticks_left = 2;
                ch->current_customer = cidx;
                customers[cidx].assigned_chef = cid;
                ch->busy_until_tick = tick + 2;
                baking_slots++;
                print_chef(tick, cid, "bakes", customers[cidx].id);
            }
        }
        pthread_mutex_unlock(&lock);
        pthread_barrier_wait(&barrier);
    }
    return NULL;
}

static void tick_advance(void){
    pthread_mutex_lock(&lock);
    int tick = atomic_load(&global_tick);

    for(int i=0;i<MAX_CHEFS;i++){
        Chef *ch=&chefs[i];
        if(ch->state==CHEF_BAKING || ch->state==CHEF_ACCEPTING){
            ch->ticks_left--;
            if(ch->ticks_left==0){
                int cidx = ch->current_customer;
                Customer *c = &customers[cidx];
                if(ch->state==CHEF_BAKING){
                    if(!c->printed_pay){
                        print_customer(tick+1, c->id, "pays");
                        c->printed_pay = true;
                    }
                    c->pay_ready_tick = tick + 2;
                    q_push(&pay_pending_head, &pay_pending_tail, cidx);
                    c->state = C_PAYING;
                    baking_slots = baking_slots>0? baking_slots-1 : 0;
                    ch->state = CHEF_IDLE; ch->current_customer=-1;
                } else {
                    print_customer(tick+1, c->id, "leaves");
                    c->state = C_LEFT;
                    in_shop--;
                    if (c->was_seated) {
                        sofa_used--;
                    }
                    if(standing_head != -1 && sofa_used < SOFA_CAPACITY){
                        int move_idx = q_pop(&standing_head,&standing_tail);
                        sofa_used++;
                        customers[move_idx].state = C_SEATED;
                        customers[move_idx].was_seated = true;
                        customers[move_idx].sit_tick = tick + 1; // Record sit time for standing customer
                        q_push(&sofa_head, &sofa_tail, move_idx);
                        print_customer(tick+1, customers[move_idx].id, "sits");
                    }
                    ch->state = CHEF_IDLE; ch->current_customer=-1;
                    register_busy = 0;
                }
            }
        }
    }

    atomic_fetch_add(&global_tick, 1);
    pthread_mutex_unlock(&lock);
}

int main(){
    char line[256];
    while(fgets(line,sizeof(line),stdin)){
        if(strstr(line,"<EOF>")!=NULL) break;
        long ts; char word[64]; long cid;
        if(sscanf(line, "%ld %63s %ld", &ts, word, &cid)==3){
            if(strcmp(word,"Customer")==0 && N<MAX_CUSTOMERS){
                customers[N].ts = ts;
                customers[N].id = cid;
                customers[N].state = C_ARRIVED;
                customers[N].next = -1;
                customers[N].sofa_slot = -1;
                customers[N].assigned_chef = 0;
                customers[N].in_standing = false;
                customers[N].printed_pay = false;
                customers[N].pay_ready_tick = 0;
                customers[N].req_ready_tick = 0;
                customers[N].was_seated = false;
                customers[N].sit_tick = 0; // Initialize sit_tick
                N++;
            }
        }
    }
    if(N==0) return 0;

    for(int i=0;i<MAX_CHEFS;i++){
        chefs[i].id = i+1;
        chefs[i].state = CHEF_IDLE;
        chefs[i].ticks_left = 0;
        chefs[i].current_customer = -1;
        chefs[i].busy_until_tick = 0;
    }

    long min_ts = customers[0].ts;
    for(int i=1;i<N;i++) if(customers[i].ts < min_ts) min_ts = customers[i].ts;
    atomic_store(&global_tick, (int)min_ts);

    pthread_barrier_init(&barrier, NULL, N + MAX_CHEFS + 1);

    pthread_t *ct = calloc(N, sizeof(pthread_t));
    for(int i=0;i<N;i++) pthread_create(&ct[i], NULL, customer_thread, (void*)(intptr_t)i);
    pthread_t cht[MAX_CHEFS];
    for(int i=0;i<MAX_CHEFS;i++) pthread_create(&cht[i], NULL, chef_thread, (void*)(intptr_t)(i+1));

    for(;;){
        pthread_barrier_wait(&barrier);
        pthread_barrier_wait(&barrier);
        tick_advance();
        bool all_left = true;
        pthread_mutex_lock(&lock);
        for(int i=0;i<N;i++){ if(customers[i].state != C_LEFT) { all_left=false; break; } }
        pthread_mutex_unlock(&lock);
        if(all_left){
            atomic_store(&shutdown_flag,true);
            break;
        }
    }

    pthread_barrier_wait(&barrier);
    tick_advance();
    pthread_barrier_wait(&barrier);

    for(int i=0;i<N;i++) pthread_join(ct[i], NULL);
    for(int i=0;i<MAX_CHEFS;i++) pthread_join(cht[i], NULL);

    pthread_barrier_destroy(&barrier);
    free(ct);
    return 0;
}

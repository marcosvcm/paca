/* does vegas, add a boost to the cwnd. with pacingg*/
// VADD 2
// RedRock

#include <linux/mm.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/inet_diag.h>
#include <net/tcp.h>

#define MinCWND 2U
#define BoostRoundMult 8U // 
#define VegasRoundMult 4U // 

static int alpha = 2;
static int beta  = 4;
static int gamma = 1;
module_param(alpha, int, 0644);
MODULE_PARM_DESC(alpha, "lower bound of packets in network");
module_param(beta, int, 0644);
MODULE_PARM_DESC(beta, "upper bound of packets in network");
module_param(gamma, int, 0644);
MODULE_PARM_DESC(gamma, "limit on increase (scale by 2)");

enum redrock_phase {
	REDROCK_PHASE_VEGAS = 0,
	REDROCK_PHASE_BOOST = 1
};

struct redrock {
	u32 beg_snd_nxt;
	u16 cntRTT;
	u32 minRTT;
	u32 baseRTT;
	u32 tempBaseRTT; // temporary baseRTT
	u32 steadyCwnd;
	u32 stMarker;
	u32 rMarker;
	u8 phase;
	u8 doing_redrock_now;
	u32 rttNow; // current RTT
	u32 roundCntr; // counter for the #CWNDs
	u32 roundCntrTime; // counter for the #(CWND time)
	u32 lastVCwnd;
};

static void redrock_enable(struct sock *sk)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	struct redrock *redrock = inet_csk_ca(sk);

	redrock->doing_redrock_now = 1;
	redrock->phase = REDROCK_PHASE_VEGAS;
	redrock->stMarker = tcp_jiffies32;
	redrock->rMarker = 0;
	redrock->beg_snd_nxt = tp->snd_nxt;
	redrock->cntRTT = 0;
	redrock->minRTT = 0x7fffffff;
	redrock->roundCntr = 0;
	redrock->roundCntrTime = 0;
}

static inline void redrock_disable(struct sock *sk)
{
	struct redrock *redrock = inet_csk_ca(sk);

	redrock->doing_redrock_now = 0;
	redrock->phase = REDROCK_PHASE_VEGAS;
	redrock->stMarker = tcp_jiffies32;
	redrock->rMarker = 0;
}

// Converts the cwnd to a pacing rate
static void redrockPaceSet(struct sock *sk, u32 cwnd){
	struct tcp_sock *tp = tcp_sk(sk);
	u64 rate;       /* bytes per second */
	u32 rtt_us;

	/* If RTT is unknown, don’t set pacing */
	if (tp->srtt_us == 0)
		return;

	/* Use smoothed RTT in microseconds (srtt_us >> 3 = ~srtt) */
	rtt_us = max(tp->srtt_us >> 3, 1U);

	/*
	 * Pacing rate = cwnd * MSS / RTT
	 * RTT is in usec, so scale to seconds.
	 */
	rate = (u64)cwnd * tp->mss_cache * USEC_PER_SEC;
	do_div(rate, rtt_us);

	WRITE_ONCE(sk->sk_pacing_rate, rate);
}

static void tcp_redrock_init(struct sock *sk)
{
	struct redrock *redrock = inet_csk_ca(sk);
	redrock->steadyCwnd = 0;
	redrock->baseRTT = 0x7fffffff;
	redrock->tempBaseRTT = 0;
	redrock_enable(sk);
}

static void tcp_redrock_pkts_acked(struct sock *sk, const struct ack_sample *sample)
{
	struct redrock *redrock = inet_csk_ca(sk);
	u32 vrtt;
	if (sample->rtt_us < 0)
		return;

	vrtt = sample->rtt_us + 1;
	if (vrtt < redrock->baseRTT)
		redrock->baseRTT = vrtt;

	redrock->minRTT = min(redrock->minRTT, vrtt);
	redrock->cntRTT++;
	
	if (redrock->phase == REDROCK_PHASE_BOOST) { // 
	}
}

static void tcp_redrock_state(struct sock *sk, u8 ca_state)
{
	if (ca_state == TCP_CA_Open)
		redrock_enable(sk);
	else
		redrock_disable(sk);
}

static void tcp_redrock_cwnd_event(struct sock *sk, enum tcp_ca_event event)
{
	if (event == CA_EVENT_CWND_RESTART || event == CA_EVENT_TX_START)
		tcp_redrock_init(sk);
}

static inline u32 tcp_redrock_ssthresh(struct tcp_sock *tp)
{
	return min(tp->snd_ssthresh, tcp_snd_cwnd(tp));
}

static u32 tcp_newvegas_ssthresh(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	return tcp_snd_cwnd(tp);
}

static void tcp_redrock_cong_avoid(struct sock *sk, u32 ack, u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct redrock *redrock = inet_csk_ca(sk);

	if (!redrock->doing_redrock_now) {
		tcp_reno_cong_avoid(sk, ack, acked);
		return;
	}

	if (after(ack, redrock->beg_snd_nxt)) {
		redrock->beg_snd_nxt = tp->snd_nxt;

		if (redrock->cntRTT <= 2) {
			tcp_reno_cong_avoid(sk, ack, acked);
		} else {
			u32 rtt = redrock->minRTT;
			u64 target_cwnd = (u64)tcp_snd_cwnd(tp) * redrock->baseRTT;
			do_div(target_cwnd, rtt);
			u32 diff;
			if (rtt > redrock->baseRTT)
				diff = tcp_snd_cwnd(tp) * (rtt - redrock->baseRTT) / redrock->baseRTT;
			else
				diff = 0;

			if (diff > gamma && tcp_in_slow_start(tp)) {
				u32 vcwnd = min(tcp_snd_cwnd(tp), (u32)target_cwnd + 1);
				redrockPaceSet(sk, vcwnd);
				tcp_snd_cwnd_set(tp, vcwnd);
				tp->snd_ssthresh = tcp_redrock_ssthresh(tp);
			} else if (tcp_in_slow_start(tp)) {
				tcp_slow_start(tp, acked);
			} else {
				redrock->roundCntr++;

				if (redrock->phase == REDROCK_PHASE_VEGAS) {
					if(redrock->roundCntr > 0){

						if (diff > beta) {
							u32 ncwnd = tcp_snd_cwnd(tp) - 1;
							redrockPaceSet(sk, ncwnd);
							tcp_snd_cwnd_set(tp, ncwnd);
							tp->snd_ssthresh = tcp_redrock_ssthresh(tp);
						} else if (diff < alpha) {
							u32 ncwnd = tcp_snd_cwnd(tp) + 1;
							redrockPaceSet(sk, ncwnd - 1);
							tcp_snd_cwnd_set(tp, ncwnd);
						}

						if (redrock->steadyCwnd == 0)
							redrock->steadyCwnd = tcp_snd_cwnd(tp);
						else
							redrock->steadyCwnd = (7 * redrock->steadyCwnd + tcp_snd_cwnd(tp)) / 8;

					}

					if (redrock->roundCntr >= VegasRoundMult) {
						redrock->phase = REDROCK_PHASE_BOOST;
						redrock->roundCntr = 0;
						redrock->lastVCwnd = tcp_snd_cwnd(tp);
						u32 newCWND = (redrock->steadyCwnd * 5) / 4;
						redrockPaceSet(sk, newCWND - 1);
						tcp_snd_cwnd_set(tp, newCWND);
					}
				} else if (redrock->phase == REDROCK_PHASE_BOOST) {
					if (redrock->roundCntr >= BoostRoundMult) {
						redrock->phase = REDROCK_PHASE_VEGAS;
						redrock->roundCntr = 0;
						u32 newCWND = redrock->lastVCwnd;
						redrockPaceSet(sk, newCWND - 1);
						tcp_snd_cwnd_set(tp, newCWND);
					}
				}
			}

			if (tcp_snd_cwnd(tp) < 2) {
				tcp_snd_cwnd_set(tp, 2);
			} else if (tcp_snd_cwnd(tp) > tp->snd_cwnd_clamp) {
				tcp_snd_cwnd_set(tp, tp->snd_cwnd_clamp);
				redrockPaceSet(sk, (tp->snd_cwnd_clamp * 7) / 8);
			}

			tp->snd_ssthresh = tcp_current_ssthresh(sk);
		}
		redrock->cntRTT = 0;
		redrock->minRTT = 0x7fffffff;
	} else if (tcp_in_slow_start(tp)) {
		tcp_slow_start(tp, acked);
	}
}

static struct tcp_congestion_ops tcp_redrock __read_mostly = {
	.init		= tcp_redrock_init,
	.ssthresh	= tcp_newvegas_ssthresh,
	.undo_cwnd	= tcp_reno_undo_cwnd,
	.cong_avoid	= tcp_redrock_cong_avoid,
	.pkts_acked	= tcp_redrock_pkts_acked,
	.set_state	= tcp_redrock_state,
	.cwnd_event	= tcp_redrock_cwnd_event,
	.owner		= THIS_MODULE,
	.name		= "redrock",
};

static int __init tcp_redrock_register(void)
{
	BUILD_BUG_ON(sizeof(struct redrock) > ICSK_CA_PRIV_SIZE);
	tcp_register_congestion_control(&tcp_redrock);
	return 0;
}

static void __exit tcp_redrock_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_redrock);
}

module_init(tcp_redrock_register);
module_exit(tcp_redrock_unregister);

MODULE_AUTHOR("M&M");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("TCP redrock");





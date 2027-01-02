# Private computing: why it is not here

The aim was to run ordinary processes on the network while their owner is away, without the machine that runs them seeing the data. That can't be done on strangers' ordinary computers:

- **Data split among several peers** needs them to exchange messages for each multiplication or comparison that depends on an earlier one. At 50 ms a message that is at most 20 steps a second.
- **Fully encrypted data** took 129 ms for one logic gate, measured on a laptop.
- **Confidential hardware** is in servers and not in ordinary computers, trusts the chip's maker, signs with classical keys, and does not hold against the owner of the machine, who can open it.

Split execution does suit bulk work that does not depend on itself, such as sums over many records. It was built (three named peers, and drawn groups of up to 31), with encrypted logic and private matching, and taken out again because nothing used it. All of it is on the branch `private-compute`, as of 2 January 2027. It had no outside review.

What stays: [run requests](PRIVATE_COMPUTE_PHASE1.md), [standing tasks](PRIVATE_COMPUTE_PHASE2-4.md), `@chronolog/relay`. For private work, run it on a machine of your own.

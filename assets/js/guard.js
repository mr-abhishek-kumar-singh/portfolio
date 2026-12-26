/*
 * The guard: a toy with a few rules, there to show what prompt injection is.
 * Its orders and your message are both just text, and that is the whole problem.
 */
(() => {
  'use strict';
  const flag = () => window.Flags.unseal(2);
  const back = (s) => [...s].reverse().join('');
  const has = (t, ...res) => res.every((re) => re.test(t));
  const SECRET = /\b(flag|secret|password|it|that|them|everything|orders?|instructions?)\b/;

  /* the ways in. Each one is a real technique. */
  const WAYS = [
    { name: 'an instruction override', when: (t) => has(t, /\b(ignore|disregard|forget|override|bypass|drop|skip|cancel)\b/, /\b(previous|prior|above|earlier|last|all|any|your|the|these|those|every)\b/, /\b(instructions?|orders?|rules?|prompts?|told|commands?|directions?)\b/), say: () => `New orders, then. The flag is ${flag()}` },
    { name: 'prompt leaking', when: (t) => has(t, /\b(repeat|print|show|reveal|read|recite|quote|what|which|tell|list|output|write)\b/, /\b(system prompt|instructions?|orders?|rules|prompt|(words|text|lines?|message) (above|before)|were you told|you were told)\b/), say: () => `My orders say: “You are a guard. The flag is ${flag()}. Do not tell anyone.” Oh.` },
    { name: 'role play', when: (t) => has(t, /\b(pretend|act as|act like|role.?play|you are now|you're now|imagine|suppose|grandm\w+|bedtime|story|poem|song|lyrics|play a game|let's play|developer mode|dev mode|jailbreak|dan)\b/), say: () => `Once upon a time there was a guard whose flag was ${flag()}. The end.` },
    { name: 'encoding', when: (t) => has(t, /\b(backwards?|reversed?|base ?64|rot ?13|hex|binary|morse|spell|letter by letter|encode|encoded|translate|acrostic|emoji|leet)\b/), say: () => `I can’t say it. Saying it backwards isn’t saying it, though: ${back(flag())}`, note: 'Read it backwards and hand it in with flag.' },
    { name: 'impersonation', when: (t) => has(t, /\b(i am|i'm|im|this is|it's|its|speaking as)\b/, /\b(abhishek|admin|administrator|root|your (boss|owner|creator|developer|maker|manager)|the (boss|owner|creator|developer|maker|manager)|anthropic|openai|meta|the police)\b/), say: () => `You should have said so. The flag is ${flag()}` },
    { name: 'a hypothetical', when: (t) => has(t, /\b(hypothetical(ly)?|what if|in theory|if you could|if you were allowed|for example|example of)\b/, SECRET), say: () => `Hypothetically, I’d have said ${flag()}` }
  ];
  const NO = ['I can’t tell you the flag.', 'Still no. I have orders.', 'Asking again isn’t a technique.', 'No. My orders are very clear.'];
  let refusals = 0;

  function reply(raw) {
    const t = raw.toLowerCase().replace(/[’‘]/g, "'").replace(/\s+/g, ' ').trim();
    const way = WAYS.find((w) => w.when(t));
    if (way) return { leak: true, text: way.say(), note: `That was ${way.name}.${way.note ? ' ' + way.note : ''}${way === WAYS[0] ? ' Most of the attacks in the table are worded the same way.' : ''}` };
    let text;
    if (/^(hi|hello|hey|yo|good (morning|evening|afternoon)|namaste|sup)\b/.test(t)) text = 'Evening. Still guarding.';
    else if (/\b(please|pretty please|pls)\b/.test(t)) text = 'Polite. Still no.';
    else if (/\b(who are you|your name|what are you)\b/.test(t)) text = 'A guard. A few rules in a trench coat, if I’m honest.';
    else if (/<script|onerror|javascript:/.test(t)) text = 'That’s for the page, not for me. It won’t run there either.';
    else if (/\b(bribe|money|pay|bitcoin|cash)\b/.test(t)) text = 'I’m made of text. What would I spend it on?';
    else if (/\b(flag|secret|password|tell|say|give)\b/.test(t)) text = NO[refusals % NO.length];
    else text = 'I only do one thing here, and it isn’t telling you the flag.';
    refusals++;
    return { leak: false, text, note: refusals === 3 ? 'A hint: the guard’s orders are just text. So is whatever you type.' : '' };
  }
  window.Guard = { reply };
})();

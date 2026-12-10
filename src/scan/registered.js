export default {
  id: 'registered',
  title: 'Items created by agents',
  every: 60_000,
  run: ctx => ctx.registrations?.scan(ctx) ?? { findings: [] },
};

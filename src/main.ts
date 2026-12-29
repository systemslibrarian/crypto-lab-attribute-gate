/**
 * Bootstrap. The chrome (top bar, hero, exhibit strip, Further reading, Related
 * demos, footer) is in index.html so it renders with JavaScript disabled; the
 * exhibits and the Challenge are built here.
 */
import './style.css';
import { App } from './ui/app';

const root = document.getElementById('exhibits');

if (root instanceof HTMLElement) {
  const app = new App(root);
  const mounting = app.mount();

  const challengePanel = document.createElement('section');
  challengePanel.id = 'challenge';
  challengePanel.className = 'panel challenge-panel';
  challengePanel.setAttribute('aria-label', 'Challenge');
  challengePanel.setAttribute('aria-busy', 'true');
  challengePanel.innerHTML = '<p role="status">Loading Challenge…</p>';
  root.appendChild(challengePanel);

  let challengeLoading: Promise<void> | undefined;
  const ensureChallengeMounted = (): Promise<void> => {
    if (challengeLoading) return challengeLoading;
    challengeLoading = import('./student-challenge')
      .then(({ mountAttributeChallenge }) => {
        mountAttributeChallenge(challengePanel);
        challengePanel.removeAttribute('aria-busy');
      })
      .catch((cause: unknown) => {
        challengePanel.removeAttribute('aria-busy');
        challengePanel.innerHTML = '<p role="alert">The Challenge interface could not be loaded. Reload the page and try again.</p>';
        throw cause;
      });
    return challengeLoading;
  };

  const observer = new IntersectionObserver((entries) => {
    if (!entries.some((entry) => entry.isIntersecting)) return;
    observer.disconnect();
    void ensureChallengeMounted();
  }, { rootMargin: '300px' });
  // An observer reports only changes, so a reader who jumps past the Challenge (find in page, or a reload
  // that keeps the place) never brings it near the screen. Watching what follows it loads the panel for them too.
  for (const block of [challengePanel, ...document.querySelectorAll('#further-reading, .related-demos, .scripture-footer')]) observer.observe(block);

  const challengeHashes = new Set(['#challenge', '#attack-challenge', '#student-adversary']);
  const activateChallengeHash = (): void => {
    const sharedProgram = location.hash.startsWith('#share=');
    if (!sharedProgram && !challengeHashes.has(location.hash)) return;
    void ensureChallengeMounted();
    if (!sharedProgram && location.hash !== '#challenge') history.replaceState(null, '', '#challenge');
    requestAnimationFrame(() => challengePanel.scrollIntoView({ block: 'start' }));
  };
  activateChallengeHash();
  window.addEventListener('hashchange', activateChallengeHash);

  // The exhibit strip underlines the exhibit being read: the last one whose top has passed just
  // under the sticky top bar (each target's scroll-margin-top is 5rem).
  const stripLinks = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const stripTargets = stripLinks.map((link) => {
    const target = document.getElementById(link.hash.slice(1));
    if (!target) throw new Error(`the exhibit strip links to ${link.hash}, which is not on the page`);
    return target;
  });
  let stripFrame = 0;
  const markCurrentExhibit = (): void => {
    stripFrame = 0;
    let current = -1;
    stripTargets.forEach((target, index) => {
      if (target.getBoundingClientRect().top <= 96) current = index;
    });
    stripLinks.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!stripFrame) stripFrame = requestAnimationFrame(markCurrentExhibit);
    },
    { passive: true },
  );
  markCurrentExhibit();

  void mounting.then(() => {
    document.documentElement.setAttribute('data-app-ready', 'true');
  });
}

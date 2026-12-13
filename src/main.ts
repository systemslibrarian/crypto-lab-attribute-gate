/**
 * Bootstrap. The chrome (top bar, hero, footer) is in index.html so it renders
 * with JavaScript disabled; everything below the hero is built here.
 */
import './style.css';
import { readingSectionMarkup } from './reading';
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
  observer.observe(challengePanel);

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

  const reading = document.createElement('section');
  reading.id = 'lecture-reading';
  reading.className = 'lecture-reading';
  reading.setAttribute('aria-labelledby', 'lecture-reading-title');
  reading.innerHTML = readingSectionMarkup();
  root.insertAdjacentElement('afterend', reading);

  void mounting.then(() => {
    document.documentElement.setAttribute('data-app-ready', 'true');
  });
}
